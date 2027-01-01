//! Separate Database At-Rest Encryption Keyring (`fort-bounty-db-aead-v1`).
//!
//! Defense-in-depth double encryption:
//! - Completely independent from both the PQ triage encryption keypair (`ML-KEM-1024 + X25519`)
//!   and the backend `ML-DSA-65` signing key.
//! - Wraps ALL stored reports, attachments, triage notes, researcher records, sessions, OAuth
//!   tokens, and sensitive DB blobs in versioned `kid`-tagged `AES-256-GCM` envelopes with a fresh
//!   96-bit CSPRNG nonce and AAD bound to `(table, pk, sk, schema_version, kid)`.
//! - Supports zero-downtime key rotation (`BOUNTY_DB_ENC_KEYRING` or `BOUNTY_DB_ENC_ACTIVE_KID` +
//!   `BOUNTY_DB_ENC_KEY` + `BOUNTY_DB_ENC_PREV_KEYS`) and full record/blob rewrap migration
//!   (`rewrap_all_db_records`) so retired keys can be dropped cleanly.

use crate::runtime;
use crate::store::{self, DbItem, ALL_TABLES};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, HashMap};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DB_ENVELOPE_VERSION: u8 = 1;
pub const DB_ENVELOPE_ALG: &str = "aes-256-gcm";
const ENC_IDX_PK_PREFIX: &str = "__enc_idx:";
const SCHEMA_ENC_IDX: &str = "enc_idx_v1";

fn enc_idx_pk(table: &str) -> String {
    format!("{ENC_IDX_PK_PREFIX}{table}")
}

fn enc_idx_sk(table: &str, pk: &str, sk: Option<&str>) -> String {
    let mut h = Sha3_256::new();
    h.update(b"fort:bounty:enc-idx:v1:");
    h.update(table.as_bytes());
    h.update(&[0x1f]);
    h.update(pk.as_bytes());
    h.update(&[0x1f]);
    if let Some(s) = sk {
        h.update(s.as_bytes());
    }
    hex::encode(h.finalize())
}

fn is_enc_idx_item(table: &str, pk: &str) -> bool {
    table == store::TABLE_ADMIN && pk.starts_with(ENC_IDX_PK_PREFIX)
}

fn record_enc_idx_entry(
    ring: &DbEncKeyring,
    table: &str,
    pk: &str,
    sk: Option<&str>,
) -> Result<(), String> {
    if is_enc_idx_item(table, pk) {
        return Ok(());
    }
    let idx_pk = enc_idx_pk(table);
    let idx_sk = enc_idx_sk(table, pk, sk);
    let ptr_bytes = serde_json::to_vec(&json!({ "pk": pk, "sk": sk }))
        .map_err(|e| format!("serialize enc_idx pointer: {e}"))?;
    let idx_env = ring.encrypt_bytes(
        store::TABLE_ADMIN,
        &idx_pk,
        Some(&idx_sk),
        SCHEMA_ENC_IDX,
        &ptr_bytes,
    )?;
    let idx_attr = serde_json::to_string(&idx_env)
        .map_err(|e| format!("serialize enc_idx envelope: {e}"))?;
    store::put_item(
        store::TABLE_ADMIN,
        &DbItem {
            pk: idx_pk,
            sk: Some(idx_sk),
            attributes_json: idx_attr,
        },
    )
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct DbKeyEntry {
    #[zeroize(skip)]
    kid: String,
    key: [u8; 32],
}

pub struct DbEncKeyring {
    active_kid: String,
    keys: HashMap<String, DbKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbEncryptedEnvelope {
    pub v: u8,
    pub alg: String,
    pub kid: String,
    pub schema: String,
    pub nonce: String,
    pub ct: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewrapReport {
    pub active_kid: String,
    pub scanned_items: u64,
    pub rewrapped_items: u64,
    pub already_current_items: u64,
    pub scanned_blobs: u64,
    pub rewrapped_blobs: u64,
    pub already_current_blobs: u64,
    pub by_previous_kid: BTreeMap<String, u64>,
}

fn decode_key_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.trim().trim_start_matches("0x");
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{label} must be exactly 64 hex characters (32-byte AES-256 key)"
        ));
    }
    let bytes = hex::decode(clean).map_err(|_| format!("invalid hex in {label}"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_prev_keys_map(raw: &str, label: &str) -> Result<Vec<(String, [u8; 32])>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') {
        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON in {label}: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("{label} JSON must be an object mapping kid -> 64-hex"))?;
        let mut out = Vec::new();
        for (k, v) in obj {
            let hex_s = v
                .as_str()
                .ok_or_else(|| format!("{label}[{k}] must be a hex string"))?;
            out.push((k.trim().to_string(), decode_key_32(hex_s, label)?));
        }
        return Ok(out);
    }
    if trimmed.starts_with('[') {
        let arr: Vec<Value> =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON array in {label}: {e}"))?;
        let mut out = Vec::new();
        for entry in arr {
            let kid = entry
                .get("kid")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{label} entry missing kid"))?;
            let hex_s = entry
                .get("key_hex")
                .or_else(|| entry.get("key"))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{label} entry {kid} missing key_hex"))?;
            out.push((kid.trim().to_string(), decode_key_32(hex_s, label)?));
        }
        return Ok(out);
    }
    let mut out = Vec::new();
    for pair in trimmed.split(',') {
        let p = pair.trim();
        if p.is_empty() {
            continue;
        }
        let (kid, hex_s) = p
            .split_once(':')
            .ok_or_else(|| format!("expected kid:hex pair in {label}"))?;
        out.push((kid.trim().to_string(), decode_key_32(hex_s, label)?));
    }
    Ok(out)
}

impl DbEncKeyring {
    /// Loads the DB at-rest encryption keyring strictly from Solid Hosted secret env vars.
    /// Ephemeral test/dev key derivation is ONLY allowed when `BOUNTY_DEV_EPHEMERAL_KEYS=1`.
    pub fn load() -> Result<Self, String> {
        let mut keys: HashMap<String, DbKeyEntry> = HashMap::new();
        let mut active_kid: Option<String> = None;

        if let Some(raw_ring) = runtime::env_var("BOUNTY_DB_ENC_KEYRING") {
            let val: Value = serde_json::from_str(&raw_ring)
                .map_err(|e| format!("invalid BOUNTY_DB_ENC_KEYRING JSON: {e}"))?;
            if let Some(obj) = val.as_object() {
                if let Some(ak) = obj.get("active_kid").and_then(Value::as_str) {
                    active_kid = Some(ak.trim().to_string());
                }
                if let Some(kmap) = obj.get("keys").and_then(Value::as_object) {
                    for (k, v) in kmap {
                        let hs = v
                            .as_str()
                            .ok_or_else(|| format!("BOUNTY_DB_ENC_KEYRING.keys.{k} must be hex"))?;
                        let key = decode_key_32(hs, "BOUNTY_DB_ENC_KEYRING")?;
                        keys.insert(k.trim().to_string(), DbKeyEntry { kid: k.trim().to_string(), key });
                    }
                } else {
                    // Direct {"kid1": "<hex>", ...} object; require BOUNTY_DB_ENC_ACTIVE_KID or single entry
                    for (k, v) in obj {
                        if k == "active_kid" {
                            continue;
                        }
                        if let Some(hs) = v.as_str() {
                            let key = decode_key_32(hs, "BOUNTY_DB_ENC_KEYRING")?;
                            keys.insert(
                                k.trim().to_string(),
                                DbKeyEntry {
                                    kid: k.trim().to_string(),
                                    key,
                                },
                            );
                        }
                    }
                }
            } else if let Some(arr) = val.as_array() {
                for entry in arr {
                    let kid = entry
                        .get("kid")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "BOUNTY_DB_ENC_KEYRING entry missing kid".to_string())?
                        .trim()
                        .to_string();
                    let hs = entry
                        .get("key_hex")
                        .or_else(|| entry.get("key"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("BOUNTY_DB_ENC_KEYRING entry {kid} missing key_hex"))?;
                    let key = decode_key_32(hs, "BOUNTY_DB_ENC_KEYRING")?;
                    let is_active = entry
                        .get("status")
                        .and_then(Value::as_str)
                        .map(|s| s.eq_ignore_ascii_case("active"))
                        .unwrap_or(false)
                        || entry.get("active").and_then(Value::as_bool).unwrap_or(false);
                    if is_active {
                        active_kid = Some(kid.clone());
                    }
                    keys.insert(kid.clone(), DbKeyEntry { kid, key });
                }
            } else {
                return Err("BOUNTY_DB_ENC_KEYRING must be JSON object or array".into());
            }
        }

        if let Some(ak) = runtime::env_var("BOUNTY_DB_ENC_ACTIVE_KID") {
            active_kid = Some(ak.trim().to_string());
        }

        if let Some(primary_hex) = runtime::env_var("BOUNTY_DB_ENC_KEY") {
            let kid = active_kid.clone().unwrap_or_else(|| "db-v1".to_string());
            let key = decode_key_32(&primary_hex, "BOUNTY_DB_ENC_KEY")?;
            active_kid = Some(kid.clone());
            keys.insert(kid.clone(), DbKeyEntry { kid, key });
        }

        if let Some(prev_raw) = runtime::env_var("BOUNTY_DB_ENC_PREV_KEYS") {
            for (kid, key) in parse_prev_keys_map(&prev_raw, "BOUNTY_DB_ENC_PREV_KEYS")? {
                keys.entry(kid.clone())
                    .or_insert(DbKeyEntry { kid, key });
            }
        }

        if keys.is_empty() {
            if runtime::env_var("BOUNTY_DEV_EPHEMERAL_KEYS").as_deref() == Some("1") {
                let seed_tag = runtime::env_var("BOUNTY_DEV_EPHEMERAL_SEED")
                    .unwrap_or_else(|| "fort-bounty-dev-ephemeral-v1".to_string());
                let mut h = Sha3_256::new();
                h.update(b"fort:bounty:dev-ephemeral:db-enc-key:v1:");
                h.update(seed_tag.as_bytes());
                let key: [u8; 32] = h.finalize().into();
                let kid = active_kid.unwrap_or_else(|| "db-dev-v1".to_string());
                keys.insert(kid.clone(), DbKeyEntry { kid: kid.clone(), key });
                return Ok(Self {
                    active_kid: kid,
                    keys,
                });
            }
            return Err(
                "BOUNTY_DB_ENC_KEY (or BOUNTY_DB_ENC_KEYRING) is required; set BOUNTY_DEV_EPHEMERAL_KEYS=1 for local dev/tests only"
                    .into(),
            );
        }

        let resolved_active = match active_kid {
            Some(ak) if keys.contains_key(&ak) => ak,
            Some(ak) => {
                return Err(format!(
                    "BOUNTY_DB_ENC_ACTIVE_KID `{ak}` not found in DB encryption keyring"
                ))
            }
            None if keys.len() == 1 => keys.keys().next().cloned().unwrap(),
            None => {
                return Err(
                    "BOUNTY_DB_ENC_ACTIVE_KID is required when multiple DB encryption keys are configured"
                        .into(),
                )
            }
        };

        Ok(Self {
            active_kid: resolved_active,
            keys,
        })
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.keys.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn build_aad(table: &str, pk: &str, sk: Option<&str>, schema: &str, kid: &str) -> Vec<u8> {
        format!(
            "fort:bounty:db:v{DB_ENVELOPE_VERSION}:{table}:{pk}:{}:{schema}:{kid}",
            sk.unwrap_or("")
        )
        .into_bytes()
    }

    pub fn encrypt_bytes(
        &self,
        table: &str,
        pk: &str,
        sk: Option<&str>,
        schema: &str,
        plaintext: &[u8],
    ) -> Result<DbEncryptedEnvelope, String> {
        let entry = self
            .keys
            .get(&self.active_kid)
            .ok_or_else(|| "active DB encryption key missing".to_string())?;
        let nonce_bytes = runtime::random_bytes::<12>()?;
        let aad = Self::build_aad(table, pk, sk, schema, &entry.kid);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&entry.key));
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "AES-256-GCM DB encryption failed".to_string())?;
        Ok(DbEncryptedEnvelope {
            v: DB_ENVELOPE_VERSION,
            alg: DB_ENVELOPE_ALG.to_string(),
            kid: entry.kid.clone(),
            schema: schema.to_string(),
            nonce: hex::encode(nonce_bytes),
            ct: B64.encode(ct),
        })
    }

    pub fn decrypt_bytes(
        &self,
        table: &str,
        pk: &str,
        sk: Option<&str>,
        expected_schema: Option<&str>,
        env: &DbEncryptedEnvelope,
    ) -> Result<Vec<u8>, String> {
        if env.v != DB_ENVELOPE_VERSION || env.alg != DB_ENVELOPE_ALG {
            return Err("unsupported DB envelope version or algorithm".into());
        }
        if let Some(exp) = expected_schema {
            if env.schema != exp {
                return Err(format!(
                    "DB envelope schema mismatch: expected `{exp}`, got `{}`",
                    env.schema
                ));
            }
        }
        let entry = self
            .keys
            .get(&env.kid)
            .ok_or_else(|| format!("unknown DB encryption key id `{}`", env.kid))?;
        let nonce_bytes = hex::decode(&env.nonce).map_err(|_| "invalid DB envelope nonce hex")?;
        if nonce_bytes.len() != 12 {
            return Err("DB envelope nonce must be 12 bytes".into());
        }
        let ct = B64
            .decode(&env.ct)
            .map_err(|_| "invalid DB envelope base64 ciphertext")?;
        let aad = Self::build_aad(table, pk, sk, &env.schema, &env.kid);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&entry.key));
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| "DB at-rest AEAD authentication failed (tampered or wrong AAD/key)".into())
    }
}

pub fn put_encrypted_json(
    table: &str,
    pk: &str,
    sk: Option<&str>,
    schema: &str,
    value: &Value,
) -> Result<(), String> {
    let ring = DbEncKeyring::load()?;
    let pt = serde_json::to_vec(value).map_err(|e| format!("serialize record failed: {e}"))?;
    let env = ring.encrypt_bytes(table, pk, sk, schema, &pt)?;
    let attr = serde_json::to_string(&env).map_err(|e| format!("serialize envelope failed: {e}"))?;
    store::put_item(
        table,
        &DbItem {
            pk: pk.to_string(),
            sk: sk.map(|s| s.to_string()),
            attributes_json: attr,
        },
    )?;
    record_enc_idx_entry(&ring, table, pk, sk)
}

/// Deletes an encrypted record AND its `ScanDisabled`-safe `__enc_idx:{table}` pointer entry.
pub fn delete_encrypted(table: &str, pk: &str, sk: Option<&str>) -> Result<(), String> {
    store::delete_item(table, pk, sk)?;
    if !is_enc_idx_item(table, pk) {
        let idx_pk = enc_idx_pk(table);
        let idx_sk = enc_idx_sk(table, pk, sk);
        let _ = store::delete_item(store::TABLE_ADMIN, &idx_pk, Some(&idx_sk));
    }
    Ok(())
}

pub fn get_encrypted_json(
    table: &str,
    pk: &str,
    sk: Option<&str>,
    expected_schema: &str,
) -> Result<Option<Value>, String> {
    let Some(item) = store::get_item(table, pk, sk, true)? else {
        return Ok(None);
    };
    let ring = DbEncKeyring::load()?;
    let env: DbEncryptedEnvelope = serde_json::from_str(&item.attributes_json)
        .map_err(|_| "corrupt encrypted DB record envelope".to_string())?;
    let pt = ring.decrypt_bytes(table, pk, sk, Some(expected_schema), &env)?;
    let val: Value = serde_json::from_slice(&pt)
        .map_err(|_| "corrupt decrypted DB JSON payload".to_string())?;
    Ok(Some(val))
}

pub fn query_encrypted_json(
    table: &str,
    pk: &str,
    sk_prefix: Option<&str>,
    expected_schema: &str,
    max_items: usize,
) -> Result<Vec<(Option<String>, Value)>, String> {
    let ring = DbEncKeyring::load()?;
    let items = store::query_all_pages(table, pk, sk_prefix, true, max_items)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let env: DbEncryptedEnvelope = serde_json::from_str(&item.attributes_json)
            .map_err(|_| "corrupt encrypted DB record envelope".to_string())?;
        let pt = ring.decrypt_bytes(table, &item.pk, item.sk.as_deref(), Some(expected_schema), &env)?;
        let val: Value = serde_json::from_slice(&pt)
            .map_err(|_| "corrupt decrypted DB JSON payload".to_string())?;
        out.push((item.sk, val));
    }
    Ok(out)
}

pub fn put_encrypted_blob(blob_key: &str, schema: &str, plaintext: &[u8]) -> Result<(), String> {
    let ring = DbEncKeyring::load()?;
    let env = ring.encrypt_bytes(store::TABLE_BLOBS, blob_key, None, schema, plaintext)?;
    let wrapped = serde_json::to_vec(&env).map_err(|e| format!("serialize blob envelope: {e}"))?;
    store::put_raw_blob(blob_key, &wrapped)
}

pub fn get_encrypted_blob(blob_key: &str, expected_schema: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = store::get_raw_blob(blob_key)? else {
        return Ok(None);
    };
    let ring = DbEncKeyring::load()?;
    let env: DbEncryptedEnvelope = serde_json::from_slice(&raw)
        .map_err(|_| "corrupt encrypted blob envelope".to_string())?;
    let pt = ring.decrypt_bytes(store::TABLE_BLOBS, blob_key, None, Some(expected_schema), &env)?;
    Ok(Some(pt))
}

/// Re-encrypts EVERY stored encrypted record across all bounty tables and every encrypted blob
/// in `solid-storage` from any older `kid` onto the currently active `BOUNTY_DB_ENC_ACTIVE_KID`.
///
/// Solid Hosted DynamoDB compatible (`ScanDisabled`-safe): paginates the encrypted key-pointer
/// index partitions `TABLE_ADMIN / __enc_idx:{table}` via `query_all_pages` and blobs via
/// `TABLE_BLOBS / BLOBS` — NEVER calls `db::scan` / `scan_table`!
pub fn rewrap_all_db_records() -> Result<RewrapReport, String> {
    let ring = DbEncKeyring::load()?;
    let active_kid = ring.active_kid().to_string();
    let mut report = RewrapReport {
        active_kid: active_kid.clone(),
        scanned_items: 0,
        rewrapped_items: 0,
        already_current_items: 0,
        scanned_blobs: 0,
        rewrapped_blobs: 0,
        already_current_blobs: 0,
        by_previous_kid: BTreeMap::new(),
    };

    for &table in ALL_TABLES {
        if table == store::TABLE_BLOBS {
            continue;
        }
        let idx_pk = enc_idx_pk(table);
        let idx_items = store::query_all_pages(store::TABLE_ADMIN, &idx_pk, None, true, 100_000)?;
        for idx_item in idx_items {
            let idx_env: DbEncryptedEnvelope = serde_json::from_str(&idx_item.attributes_json)
                .map_err(|e| {
                    format!(
                        "enc_idx {idx_pk} sk={:?} invalid envelope: {e}",
                        idx_item.sk
                    )
                })?;
            let ptr_pt = ring.decrypt_bytes(
                store::TABLE_ADMIN,
                &idx_item.pk,
                idx_item.sk.as_deref(),
                Some(SCHEMA_ENC_IDX),
                &idx_env,
            )?;
            let ptr_val: Value = serde_json::from_slice(&ptr_pt)
                .map_err(|e| format!("enc_idx {idx_pk} corrupt pointer JSON: {e}"))?;
            let Some(target_pk) = ptr_val.get("pk").and_then(Value::as_str) else {
                continue;
            };
            let target_sk = ptr_val.get("sk").and_then(Value::as_str);

            let Some(item) = store::get_item(table, target_pk, target_sk, true)? else {
                // Clean up stale index entry left behind by any deleted item
                let _ = store::delete_item(store::TABLE_ADMIN, &idx_item.pk, idx_item.sk.as_deref());
                continue;
            };

            // Rewrap the index entry itself onto `active_kid` so the retired key can be dropped cleanly!
            if idx_env.kid != active_kid {
                let new_idx_env = ring.encrypt_bytes(
                    store::TABLE_ADMIN,
                    &idx_item.pk,
                    idx_item.sk.as_deref(),
                    SCHEMA_ENC_IDX,
                    &ptr_pt,
                )?;
                let new_idx_attr = serde_json::to_string(&new_idx_env)
                    .map_err(|e| format!("serialize rewrapped enc_idx: {e}"))?;
                store::put_item(
                    store::TABLE_ADMIN,
                    &DbItem {
                        pk: idx_item.pk.clone(),
                        sk: idx_item.sk.clone(),
                        attributes_json: new_idx_attr,
                    },
                )?;
            }

            report.scanned_items += 1;
            let env: DbEncryptedEnvelope = serde_json::from_str(&item.attributes_json)
                .map_err(|e| format!("table {table} pk={} invalid envelope: {e}", item.pk))?;
            if env.kid == active_kid {
                report.already_current_items += 1;
                continue;
            }
            let old_kid = env.kid.clone();
            let pt = ring.decrypt_bytes(table, &item.pk, item.sk.as_deref(), None, &env)?;
            let new_env = ring.encrypt_bytes(table, &item.pk, item.sk.as_deref(), &env.schema, &pt)?;
            let new_attr = serde_json::to_string(&new_env)
                .map_err(|e| format!("serialize rewrapped envelope: {e}"))?;
            store::put_item(
                table,
                &DbItem {
                    pk: item.pk,
                    sk: item.sk,
                    attributes_json: new_attr,
                },
            )?;
            report.rewrapped_items += 1;
            *report.by_previous_kid.entry(old_kid).or_insert(0) += 1;
        }
    }

    for blob_key in store::list_raw_blob_keys()? {
        report.scanned_blobs += 1;
        let Some(raw) = store::get_raw_blob(&blob_key)? else {
            continue;
        };
        let env: DbEncryptedEnvelope = serde_json::from_slice(&raw)
            .map_err(|e| format!("blob {blob_key} invalid envelope: {e}"))?;
        if env.kid == active_kid {
            report.already_current_blobs += 1;
            continue;
        }
        let old_kid = env.kid.clone();
        let pt = ring.decrypt_bytes(store::TABLE_BLOBS, &blob_key, None, None, &env)?;
        let new_env = ring.encrypt_bytes(store::TABLE_BLOBS, &blob_key, None, &env.schema, &pt)?;
        let wrapped =
            serde_json::to_vec(&new_env).map_err(|e| format!("serialize rewrapped blob: {e}"))?;
        store::put_raw_blob(&blob_key, &wrapped)?;
        report.rewrapped_blobs += 1;
        *report.by_previous_kid.entry(old_kid).or_insert(0) += 1;
    }

    Ok(report)
}

pub fn keyring_status_summary() -> Result<Value, String> {
    let ring = DbEncKeyring::load()?;
    Ok(json!({
        "active_kid": ring.active_kid(),
        "loaded_kids": ring.key_ids(),
        "alg": DB_ENVELOPE_ALG,
        "envelope_version": DB_ENVELOPE_VERSION,
    }))
}
