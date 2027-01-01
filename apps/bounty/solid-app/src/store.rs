//! Persistence abstraction over Solid Hosted `solid:db@0.1.0` (KV/DynamoDB) and
//! `solid-storage` BYO S3 VFS (`/storage`), with a full isolated in-memory backend for native tests.

use serde::{Deserialize, Serialize};

pub const TABLE_REPORTS: &str = "bounty_reports";
pub const TABLE_ACCOUNTS: &str = "bounty_accounts";
pub const TABLE_AUTH: &str = "bounty_auth";
pub const TABLE_ANCHORS: &str = "bounty_anchors";
pub const TABLE_PROFILES: &str = "bounty_profiles";
pub const TABLE_ADMIN: &str = "bounty_admin";
pub const TABLE_OAUTH: &str = "bounty_oauth";
pub const TABLE_BLOBS: &str = "bounty_blobs";
/// Strictly public, non-sensitive cryptographic derivation caches (public keys, public ML-DSA
/// matrix A expanded from public `rho`, and signed `/.well-known/bounty-keys` documents).
/// Intentionally excluded from `ALL_TABLES` (which only lists encrypted tables scanned by
/// `storage_crypto::rewrap_all_db_records`).
pub const TABLE_PUB_CACHE: &str = "bounty_pub_cache";

pub const ALL_TABLES: &[&str] = &[
    TABLE_REPORTS,
    TABLE_ACCOUNTS,
    TABLE_AUTH,
    TABLE_ANCHORS,
    TABLE_PROFILES,
    TABLE_ADMIN,
    TABLE_OAUTH,
    TABLE_BLOBS,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbItem {
    pub pk: String,
    pub sk: Option<String>,
    pub attributes_json: String,
}

#[derive(Debug, Clone)]
pub struct QueryPageResult {
    pub items: Vec<DbItem>,
    pub next_sk: Option<String>,
}

#[cfg(target_arch = "wasm32")]
mod wasm_backend {
    use super::{DbItem, QueryPageResult};
    use crate::solid::db::store as db;
    use std::path::Path;

    const STORAGE_MOUNT_DIR: &str = "/storage";

    pub fn get_item(table: &str, pk: &str, sk: Option<&str>, consistent_read: bool) -> Result<Option<DbItem>, String> {
        let res = db::get_item(
            table,
            &db::KeyValue {
                pk: pk.to_string(),
                sk: sk.map(|s| s.to_string()),
            },
            consistent_read,
        )?;
        Ok(res.map(|it| DbItem {
            pk: it.pk,
            sk: it.sk,
            attributes_json: it.attributes_json,
        }))
    }

    pub fn put_item(table: &str, item: &DbItem) -> Result<(), String> {
        db::put_item(
            table,
            &db::Item {
                pk: item.pk.clone(),
                sk: item.sk.clone(),
                attributes_json: item.attributes_json.clone(),
            },
        )
    }

    pub fn delete_item(table: &str, pk: &str, sk: Option<&str>) -> Result<(), String> {
        db::delete_item(
            table,
            &db::KeyValue {
                pk: pk.to_string(),
                sk: sk.map(|s| s.to_string()),
            },
        )
    }

    pub fn query_page(
        table: &str,
        pk: &str,
        sk_prefix: Option<&str>,
        after_sk: Option<&str>,
        limit: Option<u32>,
        consistent_read: bool,
    ) -> Result<QueryPageResult, String> {
        let res = db::query_page(&db::QueryPageRequest {
            table: table.to_string(),
            pk: pk.to_string(),
            sk_prefix: sk_prefix.map(|s| s.to_string()),
            after_sk: after_sk.map(|s| s.to_string()),
            limit,
            consistent_read,
        })?;
        Ok(QueryPageResult {
            items: res
                .items
                .into_iter()
                .map(|it| DbItem {
                    pk: it.pk,
                    sk: it.sk,
                    attributes_json: it.attributes_json,
                })
                .collect(),
            next_sk: res.next_sk,
        })
    }

    pub fn scan_table(table: &str, limit: Option<u32>) -> Result<Vec<DbItem>, String> {
        let res = db::scan(table, limit)?;
        Ok(res
            .items
            .into_iter()
            .map(|it| DbItem {
                pk: it.pk,
                sk: it.sk,
                attributes_json: it.attributes_json,
            })
            .collect())
    }

    fn safe_blob_path(blob_key: &str) -> Result<String, String> {
        if blob_key.is_empty()
            || blob_key.contains("..")
            || blob_key.starts_with('/')
            || !blob_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err("invalid blob key".into());
        }
        Ok(format!("{STORAGE_MOUNT_DIR}/{blob_key}"))
    }

    const BLOB_CHUNK_BYTES: usize = 16 * 1024;

    pub fn put_raw_blob(blob_key: &str, data: &[u8]) -> Result<(), String> {
        let _ = safe_blob_path(blob_key)?;
        if Path::new(STORAGE_MOUNT_DIR).is_dir() {
            let full = safe_blob_path(blob_key)?;
            if let Some(parent) = Path::new(&full).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&full, data).is_ok() {
                return Ok(());
            }
        }
        if data.len() <= BLOB_CHUNK_BYTES {
            let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, data);
            return put_item(
                super::TABLE_BLOBS,
                &DbItem {
                    pk: "BLOBS".to_string(),
                    sk: Some(blob_key.to_string()),
                    attributes_json: format!(r#"{{"b64":"{encoded}"}}"#),
                },
            );
        }
        let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
        let mut chunk_count = 0usize;
        for (idx, chunk) in data.chunks(BLOB_CHUNK_BYTES).enumerate() {
            let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, chunk);
            put_item(
                super::TABLE_BLOBS,
                &DbItem {
                    pk: chunk_pk.clone(),
                    sk: Some(format!("{idx:06}")),
                    attributes_json: format!(r#"{{"b64":"{encoded}"}}"#),
                },
            )?;
            chunk_count = idx + 1;
        }
        put_item(
            super::TABLE_BLOBS,
            &DbItem {
                pk: "BLOBS".to_string(),
                sk: Some(blob_key.to_string()),
                attributes_json: format!(
                    r#"{{"chunked":true,"chunks":{chunk_count},"len":{}}}"#,
                    data.len()
                ),
            },
        )
    }

    fn decode_blob_attr(blob_key: &str, attributes_json: &str) -> Result<Vec<u8>, String> {
        if attributes_json.trim_start().starts_with('{') {
            let val: serde_json::Value = serde_json::from_str(attributes_json)
                .map_err(|_| "corrupt stored blob JSON".to_string())?;
            if val.get("chunked").and_then(|v| v.as_bool()) == Some(true) {
                let expected_chunks = val
                    .get("chunks")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
                let items = super::query_all_pages(
                    super::TABLE_BLOBS,
                    &chunk_pk,
                    None,
                    true,
                    expected_chunks.saturating_add(16).max(256),
                )?;
                let mut out = Vec::with_capacity(
                    val.get("len").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
                );
                for idx in 0..expected_chunks {
                    let want_sk = format!("{idx:06}");
                    let it = items
                        .iter()
                        .find(|i| i.sk.as_deref() == Some(want_sk.as_str()))
                        .ok_or_else(|| format!("missing blob chunk {idx} for {blob_key}"))?;
                    let cv: serde_json::Value = serde_json::from_str(&it.attributes_json)
                        .map_err(|_| "corrupt stored blob chunk JSON".to_string())?;
                    let cb64 = cv
                        .get("b64")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "corrupt stored blob chunk: missing b64".to_string())?;
                    let part = base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        cb64.trim(),
                    )
                    .map_err(|_| "corrupt stored blob chunk base64".to_string())?;
                    out.extend_from_slice(&part);
                }
                return Ok(out);
            }
            let b64_str = val
                .get("b64")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "corrupt stored blob: missing b64 field".to_string())?;
            return base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                b64_str.trim(),
            )
            .map_err(|_| "corrupt stored blob base64".to_string());
        }
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            attributes_json.trim(),
        )
        .map_err(|_| "corrupt stored blob base64".to_string())
    }

    pub fn get_raw_blob(blob_key: &str) -> Result<Option<Vec<u8>>, String> {
        if Path::new(STORAGE_MOUNT_DIR).is_dir() {
            let full = safe_blob_path(blob_key)?;
            if let Ok(bytes) = std::fs::read(&full) {
                return Ok(Some(bytes));
            }
        }
        if let Some(it) = get_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key), true)? {
            return Ok(Some(decode_blob_attr(blob_key, &it.attributes_json)?));
        }
        // Backward compatibility fallback for any pre-migration row keyed by `BLOB#<key>`
        if let Some(it) = get_item(super::TABLE_BLOBS, &format!("BLOB#{blob_key}"), None, true)? {
            return Ok(Some(decode_blob_attr(blob_key, &it.attributes_json)?));
        }
        Ok(None)
    }

    pub fn delete_raw_blob(blob_key: &str) -> Result<(), String> {
        if Path::new(STORAGE_MOUNT_DIR).is_dir() {
            if let Ok(full) = safe_blob_path(blob_key) {
                let _ = std::fs::remove_file(full);
            }
        }
        if let Ok(Some(it)) = get_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key), true) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&it.attributes_json) {
                if val.get("chunked").and_then(|v| v.as_bool()) == Some(true) {
                    let count = val.get("chunks").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
                    for idx in 0..count {
                        let _ = delete_item(super::TABLE_BLOBS, &chunk_pk, Some(&format!("{idx:06}")));
                    }
                }
            }
        }
        let _ = delete_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key));
        let _ = delete_item(super::TABLE_BLOBS, &format!("BLOB#{blob_key}"), None);
        Ok(())
    }

    pub fn list_raw_blob_keys() -> Result<Vec<String>, String> {
        let mut keys = Vec::new();
        if Path::new(STORAGE_MOUNT_DIR).is_dir() {
            collect_dir_blobs(Path::new(STORAGE_MOUNT_DIR), Path::new(STORAGE_MOUNT_DIR), &mut keys);
        }
        for item in super::query_all_pages(super::TABLE_BLOBS, "BLOBS", None, true, 100_000)? {
            if let Some(k) = item.sk {
                if !keys.iter().any(|x| x == &k) {
                    keys.push(k);
                }
            }
        }
        keys.sort();
        Ok(keys)
    }

    fn collect_dir_blobs(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_dir_blobs(base, &p, out);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(base) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_backend {
    use super::{DbItem, QueryPageResult};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemStore {
        tables: BTreeMap<String, BTreeMap<(String, String), DbItem>>,
        scan_disabled: bool,
    }

    thread_local! {
        static STORE: RefCell<MemStore> = RefCell::new(MemStore::default());
    }

    pub fn reset_test_store() {
        STORE.with(|s| *s.borrow_mut() = MemStore::default());
    }

    pub fn set_scan_disabled(disabled: bool) {
        STORE.with(|s| s.borrow_mut().scan_disabled = disabled);
    }

    pub fn get_item(
        table: &str,
        pk: &str,
        sk: Option<&str>,
        _consistent_read: bool,
    ) -> Result<Option<DbItem>, String> {
        let sk_key = sk.unwrap_or("").to_string();
        Ok(STORE.with(|s| {
            s.borrow()
                .tables
                .get(table)
                .and_then(|t| t.get(&(pk.to_string(), sk_key)))
                .cloned()
        }))
    }

    pub fn put_item(table: &str, item: &DbItem) -> Result<(), String> {
        let parsed: serde_json::Value = serde_json::from_str(&item.attributes_json)
            .map_err(|e| format!("invalid attributes_json: {e}"))?;
        if !parsed.is_object() {
            return Err("attributes-json must be a JSON object".to_string());
        }
        let sk_key = item.sk.clone().unwrap_or_default();
        STORE.with(|s| {
            s.borrow_mut()
                .tables
                .entry(table.to_string())
                .or_default()
                .insert((item.pk.clone(), sk_key), item.clone());
        });
        Ok(())
    }

    pub fn delete_item(table: &str, pk: &str, sk: Option<&str>) -> Result<(), String> {
        let sk_key = sk.unwrap_or("").to_string();
        STORE.with(|s| {
            if let Some(t) = s.borrow_mut().tables.get_mut(table) {
                t.remove(&(pk.to_string(), sk_key));
            }
        });
        Ok(())
    }

    pub fn query_page(
        table: &str,
        pk: &str,
        sk_prefix: Option<&str>,
        after_sk: Option<&str>,
        limit: Option<u32>,
        _consistent_read: bool,
    ) -> Result<QueryPageResult, String> {
        let max_items = limit.unwrap_or(250) as usize;
        Ok(STORE.with(|s| {
            let store = s.borrow();
            let Some(tbl) = store.tables.get(table) else {
                return QueryPageResult {
                    items: Vec::new(),
                    next_sk: None,
                };
            };
            let mut matched = Vec::new();
            for ((item_pk, item_sk), item) in tbl.iter() {
                if item_pk != pk {
                    continue;
                }
                if let Some(pref) = sk_prefix {
                    if !item_sk.starts_with(pref) {
                        continue;
                    }
                }
                if let Some(after) = after_sk {
                    if item_sk.as_str() <= after {
                        continue;
                    }
                }
                matched.push(item.clone());
            }
            let has_more = matched.len() > max_items;
            if has_more {
                matched.truncate(max_items);
            }
            let next_sk = if has_more {
                matched.last().and_then(|it| it.sk.clone())
            } else {
                None
            };
            QueryPageResult {
                items: matched,
                next_sk,
            }
        }))
    }

    pub fn scan_table(table: &str, limit: Option<u32>) -> Result<Vec<DbItem>, String> {
        let disabled = STORE.with(|s| s.borrow().scan_disabled);
        if disabled {
            return Err("ScanDisabled".to_string());
        }
        let cap = limit.unwrap_or(10_000) as usize;
        Ok(STORE.with(|s| {
            let store = s.borrow();
            let Some(tbl) = store.tables.get(table) else {
                return Vec::new();
            };
            tbl.values().take(cap).cloned().collect()
        }))
    }

    const BLOB_CHUNK_BYTES: usize = 16 * 1024;

    pub fn put_raw_blob(blob_key: &str, data: &[u8]) -> Result<(), String> {
        if blob_key.is_empty()
            || blob_key.contains("..")
            || blob_key.starts_with('/')
            || !blob_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err("invalid blob key".into());
        }
        if data.len() <= BLOB_CHUNK_BYTES {
            let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, data);
            return put_item(
                super::TABLE_BLOBS,
                &DbItem {
                    pk: "BLOBS".to_string(),
                    sk: Some(blob_key.to_string()),
                    attributes_json: format!(r#"{{"b64":"{encoded}"}}"#),
                },
            );
        }
        let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
        let mut chunk_count = 0usize;
        for (idx, chunk) in data.chunks(BLOB_CHUNK_BYTES).enumerate() {
            let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, chunk);
            put_item(
                super::TABLE_BLOBS,
                &DbItem {
                    pk: chunk_pk.clone(),
                    sk: Some(format!("{idx:06}")),
                    attributes_json: format!(r#"{{"b64":"{encoded}"}}"#),
                },
            )?;
            chunk_count = idx + 1;
        }
        put_item(
            super::TABLE_BLOBS,
            &DbItem {
                pk: "BLOBS".to_string(),
                sk: Some(blob_key.to_string()),
                attributes_json: format!(
                    r#"{{"chunked":true,"chunks":{chunk_count},"len":{}}}"#,
                    data.len()
                ),
            },
        )
    }

    pub fn get_raw_blob(blob_key: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(it) = get_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key), true)? else {
            return Ok(None);
        };
        let val: serde_json::Value = serde_json::from_str(&it.attributes_json)
            .map_err(|_| "corrupt stored blob JSON".to_string())?;
        if val.get("chunked").and_then(|v| v.as_bool()) == Some(true) {
            let expected_chunks = val
                .get("chunks")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
            let items = super::query_all_pages(
                super::TABLE_BLOBS,
                &chunk_pk,
                None,
                true,
                expected_chunks.saturating_add(16).max(256),
            )?;
            let mut out = Vec::with_capacity(
                val.get("len").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            );
            for idx in 0..expected_chunks {
                let want_sk = format!("{idx:06}");
                let chunk_it = items
                    .iter()
                    .find(|i| i.sk.as_deref() == Some(want_sk.as_str()))
                    .ok_or_else(|| format!("missing blob chunk {idx} for {blob_key}"))?;
                let cv: serde_json::Value = serde_json::from_str(&chunk_it.attributes_json)
                    .map_err(|_| "corrupt stored blob chunk JSON".to_string())?;
                let cb64 = cv
                    .get("b64")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "corrupt stored blob chunk: missing b64".to_string())?;
                let part = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, cb64)
                    .map_err(|_| "corrupt stored blob chunk base64".to_string())?;
                out.extend_from_slice(&part);
            }
            return Ok(Some(out));
        }
        let b64_s = val
            .get("b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "corrupt stored blob: missing b64".to_string())?;
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_s)
            .map_err(|_| "corrupt stored blob base64".to_string())?;
        Ok(Some(bytes))
    }

    pub fn delete_raw_blob(blob_key: &str) -> Result<(), String> {
        if let Ok(Some(it)) = get_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key), true) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&it.attributes_json) {
                if val.get("chunked").and_then(|v| v.as_bool()) == Some(true) {
                    let count = val.get("chunks").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let chunk_pk = format!("BLOB_CHUNKS#{blob_key}");
                    for idx in 0..count {
                        let _ = delete_item(super::TABLE_BLOBS, &chunk_pk, Some(&format!("{idx:06}")));
                    }
                }
            }
        }
        delete_item(super::TABLE_BLOBS, "BLOBS", Some(blob_key))
    }

    pub fn list_raw_blob_keys() -> Result<Vec<String>, String> {
        let mut keys: Vec<String> =
            super::query_all_pages(super::TABLE_BLOBS, "BLOBS", None, true, 100_000)?
                .into_iter()
                .filter_map(|it| it.sk)
                .collect();
        keys.sort();
        Ok(keys)
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_backend::{
    delete_item, delete_raw_blob, get_item, get_raw_blob, list_raw_blob_keys, put_item,
    put_raw_blob, query_page, scan_table,
};

#[cfg(not(target_arch = "wasm32"))]
pub use native_backend::{
    delete_item, delete_raw_blob, get_item, get_raw_blob, list_raw_blob_keys, put_item,
    put_raw_blob, query_page, reset_test_store, scan_table, set_scan_disabled,
};

pub fn query_all_pages(
    table: &str,
    pk: &str,
    sk_prefix: Option<&str>,
    consistent_read: bool,
    max_items: usize,
) -> Result<Vec<DbItem>, String> {
    let mut out = Vec::new();
    let mut after_sk: Option<String> = None;
    while out.len() < max_items {
        let take = ((max_items - out.len()) as u32).min(250);
        let page = query_page(
            table,
            pk,
            sk_prefix,
            after_sk.as_deref(),
            Some(take),
            consistent_read,
        )?;
        out.extend(page.items);
        match page.next_sk {
            Some(next) if !next.is_empty() => after_sk = Some(next),
            _ => break,
        }
    }
    Ok(out)
}
