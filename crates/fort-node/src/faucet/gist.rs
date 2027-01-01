//! Only the faucet writer contacts GitHub. No social identity enters consensus.
//! The gist contains a public code. Its private counterpart is bound to a
//! canonical recipient. Keep both the receipt and the GitHub ID out of logs.
use super::{
    FaucetRejection::{Cooldown, Invalid, Pending, Unavailable},
    Recipient,
};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use fort_crypto::random_bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper_util::rt::TokioIo;
use rusqlite::{Connection, TransactionBehavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{
    rustls::{ClientConfig, RootCertStore},
    TlsConnector,
};
use zeroize::Zeroizing;

pub(super) const TTL: u64 = 600;
pub(super) const ACCOUNT_SECONDS: u64 = 86_400;
const HOST: &str = "api.github.com";
const OAUTH_HOST: &str = "github.com";
pub(super) const GITHUB_OAUTH_AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const DEFAULT_OAUTH_REDIRECT_URIS: &[&str] = &[
    "https://fortitude.grexie.com/engineering/faucet/",
    "https://fortitude.grexie.com/quickstart",
    "https://fortitude.grexie.com/quickstart/",
];
const INVALID: &str = "Invalid or expired faucet code. Request a fresh code for this recipient.";
const INVALID_OAUTH: &str = "GitHub login failed or expired. Sign in with GitHub again.";
const BAD_REDIRECT_URI: &str = "Unsupported GitHub OAuth redirect URI.";
const WRONG_GIST: &str =
    "Use one public GitHub Gist with only the current code in fortitude.txt or gistfile1.txt.";
const BAD_URL: &str = "Enter https://gist.github.com/USERNAME/GIST_ID";
type Hmac256 = Hmac<Sha256>;

/// Default minimum GitHub account age in days for `github-oauth-v1` faucet anti-Sybil (`NETWORK-001`).
pub(super) const DEFAULT_MIN_GITHUB_ACCOUNT_AGE_DAYS: u64 = 30;

#[derive(Clone)]
pub(super) struct GithubOAuthConfig {
    pub(super) client_id: String,
    pub(super) client_secret: Zeroizing<String>,
    pub(super) redirect_uris: Vec<String>,
    pub(super) device_flow_enabled: bool,
    /// Minimum GitHub account age (`created_at`) in days (`NETWORK-001`; default 30, 0 disables).
    pub(super) min_account_age_days: u64,
    /// Require server-signed `oauth_state` (and PKCE when bound) on all OAuth completions (`NETWORK-005`).
    pub(super) require_oauth_state: bool,
}

impl GithubOAuthConfig {
    pub(super) fn from_env() -> Result<Option<Self>> {
        let client_id = std::env::var("FORT_FAUCET_GITHUB_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_secret = std::env::var("FORT_FAUCET_GITHUB_CLIENT_SECRET")
            .ok()
            .map(|s| Zeroizing::new(s.trim().to_string()))
            .filter(|s| !s.is_empty());
        match (client_id, client_secret) {
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => Err(anyhow!(
                "both FORT_FAUCET_GITHUB_CLIENT_ID and FORT_FAUCET_GITHUB_CLIENT_SECRET must be configured together"
            )),
            (Some(client_id), Some(client_secret)) => {
                let redirect_uris = match std::env::var("FORT_FAUCET_GITHUB_REDIRECT_URIS") {
                    Ok(raw) if !raw.trim().is_empty() => raw
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>(),
                    _ => DEFAULT_OAUTH_REDIRECT_URIS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                };
                Self::validate_redirect_uris(&redirect_uris)?;
                let device_flow_enabled = std::env::var("FORT_FAUCET_GITHUB_DEVICE_FLOW")
                    .ok()
                    .map(|v| {
                        let t = v.trim();
                        !(t.eq_ignore_ascii_case("false") || t == "0" || t.eq_ignore_ascii_case("no"))
                    })
                    .unwrap_or(true);
                let min_account_age_days = std::env::var("FORT_FAUCET_MIN_GITHUB_ACCOUNT_AGE_DAYS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(DEFAULT_MIN_GITHUB_ACCOUNT_AGE_DAYS);
                let require_oauth_state = std::env::var("FORT_FAUCET_REQUIRE_OAUTH_STATE")
                    .ok()
                    .map(|v| {
                        let t = v.trim();
                        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
                    })
                    .unwrap_or(false);
                Ok(Some(Self {
                    client_id,
                    client_secret,
                    redirect_uris,
                    device_flow_enabled,
                    min_account_age_days,
                    require_oauth_state,
                }))
            }
        }
    }

    pub(super) fn validate_redirect_uris(uris: &[String]) -> Result<()> {
        anyhow::ensure!(
            !uris.is_empty(),
            "at least one GitHub OAuth redirect URI is required"
        );
        for uri in uris {
            anyhow::ensure!(
                uri.starts_with("https://")
                    && !uri.contains('?')
                    && !uri.contains('#')
                    && !uri.chars().any(|c| c.is_whitespace() || c.is_control()),
                "invalid GitHub OAuth redirect URI: must be clean https:// without query or fragment"
            );
        }
        Ok(())
    }

    fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|allowed| allowed == uri)
    }
}

pub(super) struct Guard {
    db: Arc<Mutex<Connection>>,
    key: [u8; 32],
    chain: u64,
    slots: Semaphore,
    tls: TlsConnector,
    /// Optional authenticated GitHub API token (`NETWORK-016`: raises quota from 48/hr to 4,000/hr).
    github_token: Option<String>,
    /// Optional GitHub OAuth App config (`github-oauth-v1`): replaces public Gists with GitHub login.
    oauth: Option<GithubOAuthConfig>,
}
pub(super) struct Permit {
    account: [u8; 32],
    code: [u8; 32],
    expires: u64,
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn mac(key: &[u8], domain: &[u8]) -> Hmac256 {
    let mut m = Hmac256::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    m.update(domain);
    m
}
fn public_code(chain: u64, token: &[u8]) -> String {
    format!(
        "fortitude-{chain}-{}",
        hex::encode(&Sha256::digest(token)[..16])
    )
}
fn gist_path(link: &str) -> Result<(&str, &str)> {
    let (name, id) = link
        .trim()
        .trim_end_matches('/')
        .strip_prefix("https://gist.github.com/")
        .and_then(|s| s.split_once('/'))
        .ok_or(Invalid(BAD_URL))?;
    if !(1..=39).contains(&name.len())
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !(5..=40).contains(&id.len())
        || !id.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(Invalid(BAD_URL).into());
    }
    Ok((name, id))
}

#[derive(Deserialize)]
struct Owner {
    id: u64,
    login: String,
    #[serde(rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
struct File {
    content: String,
    truncated: bool,
}
#[derive(Deserialize)]
struct Gist {
    id: String,
    public: bool,
    owner: Owner,
    files: HashMap<String, File>,
    #[serde(default)]
    truncated: bool,
    fork_of: Option<serde_json::Value>,
}
#[derive(Deserialize)]
struct GithubOAuthTokenResponse {
    access_token: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct GithubDeviceCodeResponse {
    device_code: Option<String>,
    user_code: Option<String>,
    verification_uri: Option<String>,
    expires_in: Option<u64>,
    interval: Option<u64>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct GithubUserResponse {
    id: u64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    created_at: Option<String>,
}

/// Collapses raw IPv6 client strings to their `/64` prefix as defense-in-depth inside the faucet
/// store so rotating IPv6 host bits can never multiply lookup buckets (`NETWORK-001`).
fn normalize_client_ip_str(client: &str) -> String {
    let trimmed = client.trim();
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return crate::rpc::normalize_faucet_client_ip(ip);
    }
    trimmed.to_string()
}

/// Parses GitHub RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
fn parse_rfc3339_utc_secs(ts: &str) -> Option<u64> {
    let b = ts.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':' || b[16] != b':' || !matches!(b[b.len() - 1], b'Z' | b'z')
    {
        return None;
    }
    let parse_u = |s: &[u8]| std::str::from_utf8(s).ok()?.parse::<i64>().ok();
    let year = parse_u(&b[0..4])?;
    let month = parse_u(&b[5..7])?;
    let day = parse_u(&b[8..10])?;
    let hour = parse_u(&b[11..13])?;
    let min = parse_u(&b[14..16])?;
    let sec = parse_u(&b[17..19])?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant's exact days-from-civil algorithm (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?;
    u64::try_from(total).ok()
}

fn base64url_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
    }
    out
}

fn valid_pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn valid_pkce_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn pkce_s256_challenge(verifier: &str) -> String {
    base64url_encode_nopad(&Sha256::digest(verifier.as_bytes()))
}

fn recipient_binding_digest(r: &Recipient) -> [u8; 32] {
    let mut h = Sha256::new();
    match r {
        Recipient::Native(pay) => {
            h.update(b"native:");
            h.update(pay.display_id.as_bytes());
            h.update(pay.spend_pk);
        }
        Recipient::Token(tag, _) => {
            h.update(b"token:");
            h.update(tag);
        }
    }
    h.finalize().into()
}

fn valid_oauth_code(code: &str) -> bool {
    (8..=256).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_github_user_with_age(body: &[u8], min_age_days: u64, now_secs: u64) -> Result<u64> {
    let user: GithubUserResponse =
        serde_json::from_slice(body).map_err(|_| Invalid(INVALID_OAUTH))?;
    if user.kind != "User" || user.id == 0 {
        return Err(Invalid("A standard GitHub user account is required to use the faucet.").into());
    }
    if min_age_days > 0 {
        let created_str = user
            .created_at
            .as_deref()
            .ok_or(Invalid("GitHub account creation timestamp missing; cannot verify minimum account age."))?;
        let created_secs = parse_rfc3339_utc_secs(created_str)
            .ok_or(Invalid("Invalid GitHub account creation timestamp."))?;
        let required_secs = min_age_days.saturating_mul(86_400);
        if now_secs.saturating_sub(created_secs) < required_secs {
            return Err(Invalid(
                "GitHub account is too new for the testnet faucet (minimum account age not met).",
            )
            .into());
        }
    }
    Ok(user.id)
}

#[cfg(test)]
fn parse_github_user(body: &[u8]) -> Result<u64> {
    parse_github_user_with_age(body, 0, now().unwrap_or(0))
}

fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn oauth_code_digest(domain: &[u8], code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(code.as_bytes());
    h.finalize().into()
}

fn owner(body: &[u8], login: &str, id: &str, code: &str) -> Result<u64> {
    let g: Gist = serde_json::from_slice(body).map_err(|_| Invalid(WRONG_GIST))?;
    // GitHub calls the first text file gistfile1.txt when the filename
    // field is left blank. Accept that default under the same ownership
    // and exact-content checks as an explicitly named file.
    let file = g
        .files
        .get("fortitude.txt")
        .or_else(|| g.files.get("gistfile1.txt"))
        .ok_or(Invalid(
            "Name the file fortitude.txt, or leave GitHub’s filename field blank.",
        ))?;
    if !g.id.eq_ignore_ascii_case(id)
        || !g.public
        || g.truncated
        || g.fork_of.is_some()
        || g.owner.kind != "User"
        || g.owner.id == 0
        || !g.owner.login.eq_ignore_ascii_case(login)
        || g.files.len() != 1
        || file.truncated
    {
        return Err(Invalid(WRONG_GIST).into());
    }
    if file.content.trim_end_matches(['\r', '\n']) != code {
        return Err(
            Invalid("Paste only the current code into the Gist file, save it and retry.").into(),
        );
    }
    Ok(g.owner.id)
}

impl Guard {
    pub(super) fn open(path: &Path, chain: u64) -> Result<Self> {
        Self::connect(path, chain, None)
    }

    /// Replacements must acquire the original account journal. Never create
    /// a new key or missing tables on a failover mount.
    pub(super) fn connect(path: &Path, chain: u64, writer: Option<&str>) -> Result<Self> {
        if writer.is_some() {
            anyhow::ensure!(
                path != Path::new(":memory:") && path.is_file(),
                "existing faucet journal required for replacement"
            );
        }
        anyhow::ensure!(
            matches!(
                chain,
                crate::LEGACY_TESTNET_4080_CHAIN_ID | crate::FINAL_TESTNET_CHAIN_ID
            ),
            "faucet is restricted to Fortitude testnets"
        );
        let db = if path == Path::new(":memory:") {
            Connection::open_in_memory()?
        } else {
            // Resolve only the directory (e.g. /var on macOS). Keep NOFOLLOW
            // for the journal itself and refuse a linked file before chmod.
            let name = path
                .file_name()
                .ok_or_else(|| anyhow!("missing journal name"))?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let full = parent.canonicalize()?.join(name);
            let path = full.as_path();
            // The durable writer owns a private directory. Set permissions before
            // creating identity_key, and repair existing files on upgrade.
            #[cfg(unix)]
            {
                use std::fs::{OpenOptions, Permissions};
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
                match path.symlink_metadata() {
                    Ok(m) => {
                        anyhow::ensure!(m.is_file() && m.nlink() == 1, "invalid faucet journal")
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(writer.is_none())
                    .truncate(false)
                    .mode(0o600)
                    .open(path)?;
                let m = file.metadata()?;
                anyhow::ensure!(m.is_file() && m.nlink() == 1, "invalid faucet journal");
                if m.mode() & 0o7777 != 0o600 {
                    file.set_permissions(Permissions::from_mode(0o600))?;
                }
                anyhow::ensure!(
                    file.metadata()?.mode() & 0o7777 == 0o600,
                    "private journal required"
                );
            }
            use rusqlite::OpenFlags;
            Connection::open_with_flags(
                path,
                (if writer.is_some() {
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                } else {
                    OpenFlags::default()
                }) | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?
        };
        db.execute_batch(
            "PRAGMA busy_timeout=10000;
            PRAGMA journal_mode=DELETE;
            PRAGMA synchronous=FULL;
            PRAGMA locking_mode=EXCLUSIVE;",
        )?;
        if writer.is_some() {
            db.execute_batch("BEGIN EXCLUSIVE")?;
            let ok: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
            anyhow::ensure!(ok == "ok", "faucet journal failed integrity check");
            db.prepare("SELECT key, until FROM spent LIMIT 0")?;
            db.prepare("SELECT client, at FROM lookups LIMIT 0")?;
        } else {
            db.execute_batch("CREATE TABLE IF NOT EXISTS lookups (client BLOB NOT NULL, at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS lookup_time ON lookups(at);
            CREATE TABLE IF NOT EXISTS identity_key (id INTEGER PRIMARY KEY CHECK(id=1), key BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS spent (key BLOB PRIMARY KEY, until INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS expires ON spent(until);")?;
            db.execute(
                "INSERT OR IGNORE INTO identity_key VALUES(1,?)",
                [random_bytes::<32>()?.as_slice()],
            )?;
        }
        let key = db.query_row("SELECT key FROM identity_key WHERE id=1", [], |r| {
            r.get::<_, [u8; 32]>(0)
        })?;
        if let Some(expected) = writer {
            // Adopt the intact pre-R10 database once, then pin the original
            // identity key, chain and funded address across replacements.
            let mut binding = mac(&key, b"fort:faucet:writer:v1:");
            binding.update(&chain.to_le_bytes());
            binding.update(expected.as_bytes());
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS writer_binding
                (id INTEGER PRIMARY KEY CHECK(id=1), tag BLOB NOT NULL)",
            )?;
            db.execute(
                "INSERT OR IGNORE INTO writer_binding VALUES(1,?)",
                [binding.clone().finalize().into_bytes().as_slice()],
            )?;
            let tag: Vec<u8> =
                db.query_row("SELECT tag FROM writer_binding WHERE id=1", [], |r| {
                    r.get(0)
                })?;
            binding
                .verify_slice(&tag)
                .map_err(|_| anyhow!("faucet writer identity changed"))?;
            db.execute_batch("COMMIT")?;
        }
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // `PQ-006`: enforce TLS 1.3 strictly prioritizing hybrid post-quantum `X25519MLKEM768` #1.
        let mut pq_provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let mut ordered_kx = Vec::with_capacity(pq_provider.kx_groups.len() + 1);
        ordered_kx.push(tokio_rustls::rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
        for grp in pq_provider.kx_groups {
            if grp.name() != tokio_rustls::rustls::NamedGroup::X25519MLKEM768 {
                ordered_kx.push(grp);
            }
        }
        pq_provider.kx_groups = ordered_kx;
        let config = ClientConfig::builder_with_provider(Arc::new(pq_provider))
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let github_token = std::env::var("FORT_FAUCET_GITHUB_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let oauth = GithubOAuthConfig::from_env()?;
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            key,
            chain,
            slots: Semaphore::new(4),
            tls: Arc::new(config).into(),
            github_token,
            oauth,
        })
    }

    #[cfg(test)]
    pub(super) fn with_oauth_config(mut self, cfg: GithubOAuthConfig) -> Result<Self> {
        GithubOAuthConfig::validate_redirect_uris(&cfg.redirect_uris)?;
        self.oauth = Some(cfg);
        Ok(self)
    }

    pub(super) fn oauth_config(&self) -> Option<&GithubOAuthConfig> {
        self.oauth.as_ref()
    }
    fn binding(&self, r: &Recipient, nonce: &[u8]) -> Hmac256 {
        let mut m = mac(&self.key, b"fortitude/faucet/gist/v1");
        m.update(&self.chain.to_be_bytes());
        m.update(nonce);
        match r {
            Recipient::Native(a) => {
                m.update(b"FORT");
                m.update(&a.spend_pk);
                m.update(&a.viewing_ek);
            }
            Recipient::Token(t, _) => {
                m.update(b"FRC20");
                m.update(t);
            }
        }
        m
    }
    pub(super) fn issue(&self, r: &Recipient) -> Result<serde_json::Value> {
        let mut raw = [0u8; 56];
        raw[..8].copy_from_slice(&now()?.to_be_bytes());
        raw[8..24].copy_from_slice(&random_bytes::<16>()?);
        let tag = self.binding(r, &raw[..24]).finalize().into_bytes();
        raw[24..].copy_from_slice(&tag);
        Ok(
            serde_json::json!({"code":public_code(self.chain,&raw),"claim_token":hex::encode(raw),"expires_in":TTL}),
        )
    }
    fn check(&self, r: &Recipient, token: &str, at: u64) -> Result<([u8; 56], u64)> {
        let mut raw = [0; 56];
        hex::decode_to_slice(token, &mut raw).map_err(|_| Invalid(INVALID))?;
        self.binding(r, &raw[..24])
            .verify_slice(&raw[24..])
            .map_err(|_| Invalid(INVALID))?;
        let issued = u64::from_be_bytes(raw[..8].try_into()?);
        if at < issued || at - issued >= TTL {
            return Err(Invalid(INVALID).into());
        }
        Ok((raw, issued + TTL))
    }
    async fn post_oauth_json(&self, path: &str, payload: &str) -> Result<Bytes> {
        anyhow::ensure!(
            matches!(path, "/login/oauth/access_token" | "/login/device/code"),
            "disallowed github oauth path"
        );
        let stream = TcpStream::connect((OAUTH_HOST, 443)).await?;
        let stream = self.tls.connect(OAUTH_HOST.try_into()?, stream).await?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let request = http::Request::post(path)
            .header("Host", OAUTH_HOST)
            .header("User-Agent", "Fortitude-Testnet-Faucet")
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Connection", "close")
            .body(Full::new(Bytes::copy_from_slice(payload.as_bytes())))?;
        let response = async {
            let res = tx.send_request(request).await?;
            match res.status().as_u16() {
                200 => Ok(Limited::new(res.into_body(), 64 * 1024)
                    .collect()
                    .await
                    .map_err(|_| anyhow!("github oauth response read failed"))?
                    .to_bytes()),
                400 | 401 | 403 | 422 => Err(Invalid(INVALID_OAUTH).into()),
                429 => {
                    let seconds = res
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                        .unwrap_or(60)
                        .clamp(1, 3600);
                    Err(Cooldown(seconds).into())
                }
                _ => Err(anyhow!("github oauth service unavailable")),
            }
        };
        tokio::pin!(response);
        tokio::select! {
            result=&mut response=>result,
            result=conn=>{result?;response.await}
        }
    }

    async fn fetch_github_user(&self, access_token: &str, min_age_days: u64) -> Result<u64> {
        let stream = TcpStream::connect((HOST, 443)).await?;
        let stream = self.tls.connect(HOST.try_into()?, stream).await?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let request = http::Request::get("/user")
            .header("Host", HOST)
            .header("User-Agent", "Fortitude-Testnet-Faucet")
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())?;
        let response = async {
            let res = tx.send_request(request).await?;
            match res.status().as_u16() {
                200 => {
                    let body = Limited::new(res.into_body(), 64 * 1024)
                        .collect()
                        .await
                        .map_err(|_| anyhow!("github user read failed"))?
                        .to_bytes();
                    parse_github_user_with_age(&body, min_age_days, now()?)
                }
                401 | 403 => Err(Invalid(INVALID_OAUTH).into()),
                429 => {
                    let seconds = res
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                        .unwrap_or(60)
                        .clamp(1, 3600);
                    Err(Cooldown(seconds).into())
                }
                _ => Err(anyhow!("github api unavailable")),
            }
        };
        tokio::pin!(response);
        tokio::select! {
            result=&mut response=>result,
            result=conn=>{result?;response.await}
        }
    }

    /// Best-effort revocation of the single-use OAuth bearer token so no live GitHub token lingers
    /// after verifying the user's numeric GitHub ID (preserves the app grant for fast repeat logins).
    async fn revoke_oauth_token(&self, oauth: &GithubOAuthConfig, access_token: &str) {
        let Ok(stream) = TcpStream::connect((HOST, 443)).await else {
            return;
        };
        let Ok(server_name) = HOST.try_into() else {
            return;
        };
        let Ok(stream) = self.tls.connect(server_name, stream).await else {
            return;
        };
        let Ok((mut tx, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
        else {
            return;
        };
        let basic = Zeroizing::new(base64_encode_standard(
            format!("{}:{}", oauth.client_id, oauth.client_secret.as_str()).as_bytes(),
        ));
        let body = Zeroizing::new(
            serde_json::json!({ "access_token": access_token }).to_string(),
        );
        let Ok(request) = http::Request::delete(format!("/applications/{}/token", oauth.client_id))
            .header("Host", HOST)
            .header("User-Agent", "Fortitude-Testnet-Faucet")
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Authorization", format!("Basic {}", basic.as_str()))
            .header("Content-Type", "application/json")
            .header("Connection", "close")
            .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        else {
            return;
        };
        let _ = tokio::select! {
            res = tx.send_request(request) => res.ok().map(|_| ()),
            res = conn => res.ok(),
        };
    }

    async fn reserve_oauth_lookup(
        &self,
        client: &str,
        code_digest: Option<[u8; 32]>,
        min_gap_secs: i64,
        per_ip_cap: i64,
    ) -> Result<()> {
        let normalized_client = normalize_client_ip_str(client);
        let mut m = mac(&self.key, b"fortitude/faucet/lookup/v1");
        m.update(normalized_client.as_bytes());
        let client: [u8; 32] = m.finalize().into_bytes().into();
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = db.lock().map_err(|_| anyhow!("faucet store unavailable"))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current = now()?;
            if let Some(code) = code_digest {
                if tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM spent WHERE key=? AND until>?)",
                    rusqlite::params![code.as_slice(), i64::try_from(current)?],
                    |row| row.get::<_, bool>(0),
                )? {
                    return Err(Invalid(INVALID_OAUTH).into());
                }
            }
            Self::admit_oauth_lookup(&tx, &client, i64::try_from(current)?, min_gap_secs, per_ip_cap)?;
            tx.commit()?;
            Ok(())
        })
        .await?
    }

    fn admit_oauth_lookup(
        tx: &rusqlite::Transaction<'_>,
        client: &[u8; 32],
        at: i64,
        min_gap_secs: i64,
        per_ip_cap: i64,
    ) -> Result<()> {
        tx.execute("DELETE FROM lookups WHERE at<=?", [at.saturating_sub(3600)])?;
        let (count, oldest, newest): (i64, i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(min(at),0),coalesce(max(at),0) FROM lookups WHERE client=?",
            [client.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let (total, first): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(min(at),0) FROM lookups",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let global_cap = 4_000i64;
        let mut retry = 0i64;
        if count > 0 {
            retry = newest.saturating_add(min_gap_secs).saturating_sub(at);
        }
        if count >= per_ip_cap {
            retry = retry.max(oldest.saturating_add(3600).saturating_sub(at));
        }
        if total >= global_cap {
            retry = retry.max(first.saturating_add(3600).saturating_sub(at));
        }
        if retry > 0 {
            return Err(Cooldown(u64::try_from(retry)?).into());
        }
        tx.execute(
            "INSERT INTO lookups(client,at) VALUES(?,?)",
            rusqlite::params![client.as_slice(), at],
        )?;
        Ok(())
    }

    pub(super) fn permit_for_oauth_uid(
        &self,
        r: &Recipient,
        uid: u64,
        code_digest: [u8; 32],
        expires: u64,
    ) -> Permit {
        let mut m = mac(&self.key, b"fortitude/faucet/account/v1");
        m.update(&self.chain.to_be_bytes());
        m.update(&uid.to_be_bytes());
        m.update(&[u8::from(matches!(r, Recipient::Native(_)))]);
        Permit {
            account: m.finalize().into_bytes().into(),
            code: code_digest,
            expires,
        }
    }

    /// Issues a short-lived server-signed single-use OAuth `state` bound to
    /// `(chain_id, recipient, redirect_uri, optional PKCE S256 code_challenge)` (`NETWORK-005`).
    pub(super) fn issue_oauth_state(
        &self,
        r: &Recipient,
        redirect_uri: &str,
        code_challenge: Option<&str>,
    ) -> Result<serde_json::Value> {
        let oauth = self
            .oauth
            .as_ref()
            .ok_or(Unavailable("GitHub OAuth login is not configured on this faucet"))?;
        let redirect_uri = redirect_uri.trim();
        if !oauth.allows_redirect_uri(redirect_uri) {
            return Err(Invalid(BAD_REDIRECT_URI).into());
        }
        let challenge_str = match code_challenge.map(str::trim).filter(|s| !s.is_empty()) {
            Some(c) => {
                if !valid_pkce_challenge(c) {
                    return Err(Invalid("Invalid PKCE S256 code_challenge.").into());
                }
                c
            }
            None => "",
        };
        let nonce: [u8; 16] = random_bytes()?;
        let exp = now()?.saturating_add(TTL);
        let rcpt_digest = recipient_binding_digest(r);
        let mut m = mac(&self.key, b"fortitude/faucet/oauth-state/v1");
        m.update(&self.chain.to_be_bytes());
        m.update(&exp.to_be_bytes());
        m.update(&nonce);
        m.update(&rcpt_digest);
        m.update(&(redirect_uri.len() as u32).to_be_bytes());
        m.update(redirect_uri.as_bytes());
        m.update(&(challenge_str.len() as u32).to_be_bytes());
        m.update(challenge_str.as_bytes());
        let tag: [u8; 32] = m.finalize().into_bytes().into();
        let state = format!(
            "v1.{}.{}.{}.{}",
            exp,
            hex::encode(nonce),
            challenge_str,
            hex::encode(tag)
        );
        Ok(serde_json::json!({
            "ok": true,
            "state": state,
            "expires_in": TTL,
            "pkce_bound": !challenge_str.is_empty(),
        }))
    }

    /// Verifies and consumes a server-signed OAuth `state` token (and optional PKCE `code_verifier`)
    /// bound to `(recipient, redirect_uri)` (`NETWORK-005`), preventing cross-recipient OAuth code injection.
    pub(super) async fn validate_and_consume_oauth_state(
        &self,
        r: &Recipient,
        redirect_uri: &str,
        state: &str,
        code_verifier: Option<&str>,
    ) -> Result<()> {
        let parts: Vec<&str> = state.trim().split('.').collect();
        if parts.len() != 5 || parts[0] != "v1" {
            return Err(Invalid("Invalid OAuth state token.").into());
        }
        let exp: u64 = parts[1]
            .parse()
            .map_err(|_| Invalid("Invalid OAuth state expiry."))?;
        let current = now()?;
        if current > exp {
            return Err(Invalid("OAuth state token expired. Restart GitHub sign-in.").into());
        }
        let nonce_bytes =
            hex::decode(parts[2]).map_err(|_| Invalid("Invalid OAuth state nonce."))?;
        if nonce_bytes.len() != 16 {
            return Err(Invalid("Invalid OAuth state nonce length.").into());
        }
        let challenge_str = parts[3];
        if !challenge_str.is_empty() && !valid_pkce_challenge(challenge_str) {
            return Err(Invalid("Invalid OAuth state PKCE challenge.").into());
        }
        let tag_bytes = hex::decode(parts[4]).map_err(|_| Invalid("Invalid OAuth state MAC."))?;
        if tag_bytes.len() != 32 {
            return Err(Invalid("Invalid OAuth state MAC length.").into());
        }
        let rcpt_digest = recipient_binding_digest(r);
        let mut m = mac(&self.key, b"fortitude/faucet/oauth-state/v1");
        m.update(&self.chain.to_be_bytes());
        m.update(&exp.to_be_bytes());
        m.update(&nonce_bytes);
        m.update(&rcpt_digest);
        m.update(&(redirect_uri.len() as u32).to_be_bytes());
        m.update(redirect_uri.as_bytes());
        m.update(&(challenge_str.len() as u32).to_be_bytes());
        m.update(challenge_str.as_bytes());
        m.verify_slice(&tag_bytes)
            .map_err(|_| Invalid("OAuth state mismatch for recipient or redirect URI."))?;

        if !challenge_str.is_empty() {
            let verifier = code_verifier
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or(Invalid("PKCE code_verifier is required for this OAuth state."))?;
            if !valid_pkce_verifier(verifier) {
                return Err(Invalid("Invalid PKCE code_verifier format.").into());
            }
            let derived = pkce_s256_challenge(verifier);
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                derived.as_bytes(),
                challenge_str.as_bytes(),
            )) {
                return Err(Invalid("PKCE code_verifier does not match code_challenge.").into());
            }
        }
        // Single-use replay guard persisted in SQLite `spent` table!
        let state_digest = oauth_code_digest(b"fortitude/faucet/oauth-state-used/v1:", state.trim());
        let db = Arc::clone(&self.db);
        let until_i64 = i64::try_from(exp.saturating_add(60))?;
        let now_i64 = i64::try_from(current)?;
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = db.lock().map_err(|_| anyhow!("faucet store unavailable"))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM spent WHERE until<=?", [now_i64])?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO spent(key, until) VALUES(?, ?)",
                rusqlite::params![state_digest.as_slice(), until_i64],
            )?;
            if inserted == 0 {
                return Err(Invalid("OAuth state token has already been used.").into());
            }
            tx.commit()?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    pub(super) async fn verify_oauth_code_with_state(
        &self,
        client: &str,
        r: &Recipient,
        code: &str,
        redirect_uri: &str,
        oauth_state: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Result<Permit> {
        let oauth = self
            .oauth
            .as_ref()
            .ok_or(Unavailable("GitHub OAuth login is not configured on this faucet"))?;
        let code = code.trim();
        let redirect_uri = redirect_uri.trim();
        // `NETWORK-001`: Reject syntactically malformed OAuth codes & redirect URIs BEFORE
        // touching `slots`, SQLite, or the global GitHub lookup quota!
        if !valid_oauth_code(code) {
            return Err(Invalid(INVALID_OAUTH).into());
        }
        if !oauth.allows_redirect_uri(redirect_uri) {
            return Err(Invalid(BAD_REDIRECT_URI).into());
        }
        match oauth_state.map(str::trim).filter(|s| !s.is_empty()) {
            Some(st) => {
                self.validate_and_consume_oauth_state(r, redirect_uri, st, code_verifier)
                    .await?;
            }
            None => {
                if code_verifier.is_some_and(|v| !v.trim().is_empty()) {
                    return Err(
                        Invalid("OAuth state token is required when code_verifier is provided.")
                            .into(),
                    );
                }
                if oauth.require_oauth_state {
                    return Err(
                        Invalid("Server-signed OAuth state token is required for this faucet.")
                            .into(),
                    );
                }
            }
        }
        self.verify_oauth_code(client, r, code, redirect_uri).await
    }

    pub(super) async fn verify_oauth_code(
        &self,
        client: &str,
        r: &Recipient,
        code: &str,
        redirect_uri: &str,
    ) -> Result<Permit> {
        let oauth = self
            .oauth
            .as_ref()
            .ok_or(Unavailable("GitHub OAuth login is not configured on this faucet"))?;
        let code = code.trim();
        let redirect_uri = redirect_uri.trim();
        if !valid_oauth_code(code) {
            return Err(Invalid(INVALID_OAUTH).into());
        }
        if !oauth.allows_redirect_uri(redirect_uri) {
            return Err(Invalid(BAD_REDIRECT_URI).into());
        }
        let code_digest = oauth_code_digest(b"fortitude/faucet/oauth-code/v1:", code);
        let _slot = self.slots.try_acquire().map_err(|_| Cooldown(3))?;
        self.reserve_oauth_lookup(client, Some(code_digest), 5, 12)
            .await?;
        let payload = Zeroizing::new(
            serde_json::json!({
                "client_id": oauth.client_id,
                "client_secret": oauth.client_secret.as_str(),
                "code": code,
                "redirect_uri": redirect_uri,
            })
            .to_string(),
        );
        let body = timeout(
            Duration::from_secs(7),
            self.post_oauth_json("/login/oauth/access_token", &payload),
        )
        .await??;
        let tok: GithubOAuthTokenResponse =
            serde_json::from_slice(&body).map_err(|_| Invalid(INVALID_OAUTH))?;
        if let Some(err) = tok.error.as_deref() {
            return match err {
                "bad_verification_code" | "expired_token" | "incorrect_client_credentials" => {
                    Err(Invalid(INVALID_OAUTH).into())
                }
                "redirect_uri_mismatch" => Err(Invalid(BAD_REDIRECT_URI).into()),
                _ => Err(Invalid(INVALID_OAUTH).into()),
            };
        }
        let access_token = Zeroizing::new(
            tok.access_token
                .filter(|t| !t.trim().is_empty())
                .ok_or(Invalid(INVALID_OAUTH))?,
        );
        let uid = timeout(
            Duration::from_secs(7),
            self.fetch_github_user(access_token.as_str(), oauth.min_account_age_days),
        )
        .await??;
        let _ = timeout(
            Duration::from_secs(3),
            self.revoke_oauth_token(oauth, access_token.as_str()),
        )
        .await;
        drop(access_token);
        let expires = now()?.saturating_add(TTL);
        let permit = self.permit_for_oauth_uid(r, uid, code_digest, expires);
        self.check_or_spend(&permit, false).await?;
        Ok(permit)
    }

    pub(super) async fn start_device_flow(&self, client: &str) -> Result<serde_json::Value> {
        let oauth = self
            .oauth
            .as_ref()
            .filter(|o| o.device_flow_enabled)
            .ok_or(Unavailable("GitHub Device Flow is not enabled on this faucet"))?;
        let _slot = self.slots.try_acquire().map_err(|_| Cooldown(3))?;
        self.reserve_oauth_lookup(client, None, 5, 12).await?;
        let payload = serde_json::json!({
            "client_id": oauth.client_id,
        })
        .to_string();
        let body = timeout(
            Duration::from_secs(7),
            self.post_oauth_json("/login/device/code", &payload),
        )
        .await??;
        let resp: GithubDeviceCodeResponse =
            serde_json::from_slice(&body).map_err(|_| anyhow!("invalid github device response"))?;
        if resp.error.is_some() {
            return Err(Unavailable("GitHub Device Flow is unavailable on this OAuth app").into());
        }
        let device_code = resp
            .device_code
            .filter(|s| valid_oauth_code(s))
            .ok_or_else(|| anyhow!("missing device_code"))?;
        let user_code = resp
            .user_code
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing user_code"))?;
        let verification_uri = resp
            .verification_uri
            .filter(|u| u.starts_with("https://github.com/"))
            .unwrap_or_else(|| "https://github.com/login/device".to_string());
        Ok(serde_json::json!({
            "ok": true,
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "expires_in": resp.expires_in.unwrap_or(900),
            "interval": resp.interval.unwrap_or(5).max(5),
        }))
    }

    pub(super) async fn verify_device_code(
        &self,
        client: &str,
        r: &Recipient,
        device_code: &str,
    ) -> Result<Permit> {
        let oauth = self
            .oauth
            .as_ref()
            .filter(|o| o.device_flow_enabled)
            .ok_or(Unavailable("GitHub Device Flow is not enabled on this faucet"))?;
        let device_code = device_code.trim();
        if !valid_oauth_code(device_code) {
            return Err(Invalid(INVALID_OAUTH).into());
        }
        let code_digest = oauth_code_digest(b"fortitude/faucet/oauth-device/v1:", device_code);
        let _slot = self.slots.try_acquire().map_err(|_| Cooldown(3))?;
        self.reserve_oauth_lookup(client, Some(code_digest), 4, 60)
            .await?;
        let payload = Zeroizing::new(
            serde_json::json!({
                "client_id": oauth.client_id,
                "client_secret": oauth.client_secret.as_str(),
                "device_code": device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            })
            .to_string(),
        );
        let body = timeout(
            Duration::from_secs(7),
            self.post_oauth_json("/login/oauth/access_token", &payload),
        )
        .await??;
        let tok: GithubOAuthTokenResponse =
            serde_json::from_slice(&body).map_err(|_| Invalid(INVALID_OAUTH))?;
        if let Some(err) = tok.error.as_deref() {
            return match err {
                "authorization_pending" => Err(Pending(
                    "Waiting for GitHub sign-in approval. Finish authorizing in your browser and retry.",
                )
                .into()),
                "slow_down" => Err(Cooldown(10).into()),
                "expired_token" | "access_denied" => Err(Invalid(
                    "GitHub device authorization expired or was cancelled. Start again.",
                )
                .into()),
                _ => Err(Invalid(INVALID_OAUTH).into()),
            };
        }
        let access_token = Zeroizing::new(
            tok.access_token
                .filter(|t| !t.trim().is_empty())
                .ok_or(Invalid(INVALID_OAUTH))?,
        );
        let uid = timeout(
            Duration::from_secs(7),
            self.fetch_github_user(access_token.as_str(), oauth.min_account_age_days),
        )
        .await??;
        let _ = timeout(
            Duration::from_secs(3),
            self.revoke_oauth_token(oauth, access_token.as_str()),
        )
        .await;
        drop(access_token);
        let expires = now()?.saturating_add(TTL);
        let permit = self.permit_for_oauth_uid(r, uid, code_digest, expires);
        self.check_or_spend(&permit, false).await?;
        Ok(permit)
    }

    // No arbitrary URLs, redirects, credentials, raw file fetches or proxy settings.
    async fn lookup(&self, id: &str) -> Result<Bytes> {
        let stream = TcpStream::connect((HOST, 443)).await?;
        let stream = self.tls.connect(HOST.try_into()?, stream).await?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let mut req_builder = http::Request::get(format!("/gists/{id}"))
            .header("Host", HOST)
            .header("User-Agent", "Fortitude-Testnet-Faucet")
            .header("Accept", "application/vnd.github+json")
            .header("Connection", "close");
        if let Some(ref tok) = self.github_token {
            req_builder = req_builder.header("Authorization", format!("Bearer {tok}"));
        }
        let request = req_builder.body(Empty::<Bytes>::new())?;
        // Poll the connection in this future so a deadline also cancels socket IO.
        let response = async {
            let res = tx.send_request(request).await?;
            match res.status().as_u16() {
                200 => Ok(Limited::new(res.into_body(), 256 * 1024)
                    .collect()
                    .await
                    .map_err(|_| anyhow!("gist read failed"))?
                    .to_bytes()),
                404 | 422 => Err(Invalid(WRONG_GIST).into()),
                403 | 429 => {
                    let seconds = res
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                        .or_else(|| {
                            res.headers()
                                .get("x-ratelimit-reset")?
                                .to_str()
                                .ok()?
                                .parse::<u64>()
                                .ok()?
                                .checked_sub(now().ok()?)
                        })
                        .unwrap_or(60)
                        .clamp(1, 3600);
                    Err(Cooldown(seconds).into())
                }
                _ => Err(anyhow!("gist service unavailable")),
            }
        };
        tokio::pin!(response);
        tokio::select! {
            result=&mut response=>result,
            result=conn=>{result?;response.await}
        }
    }
    fn permit(&self, r: &Recipient, uid: u64, raw: &[u8], expires: u64) -> Permit {
        let mut m = mac(&self.key, b"fortitude/faucet/account/v1");
        m.update(&self.chain.to_be_bytes());
        m.update(&uid.to_be_bytes());
        m.update(&[u8::from(matches!(r, Recipient::Native(_)))]);
        Permit {
            account: m.finalize().into_bytes().into(),
            code: Sha256::digest(raw).into(),
            expires,
        }
    }
    // Count outbound attempts, including failed, cancelled and timed-out requests.
    // The private journal retains only keyed IP digests for the rolling window.
    // Anonymous GitHub access shares an egress quota. Keep a margin for other uses.
    async fn reserve_lookup(&self, client: &str, code: [u8; 32], expires: u64) -> Result<()> {
        let mut m = mac(&self.key, b"fortitude/faucet/lookup/v1");
        m.update(client.as_bytes());
        let client: [u8; 32] = m.finalize().into_bytes().into();
        let db = Arc::clone(&self.db);
        let authenticated = self.github_token.is_some();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = db.lock().map_err(|_| anyhow!("faucet store unavailable"))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current = now()?;
            if current >= expires
                || current < expires.saturating_sub(TTL)
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM spent WHERE key=? AND until>?)",
                    rusqlite::params![code.as_slice(), i64::try_from(current)?],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(Invalid(INVALID).into());
            }
            Self::admit_lookup(&tx, &client, i64::try_from(current)?, authenticated)?;
            tx.commit()?;
            Ok(())
        })
        .await?
    }

    fn admit_lookup(
        tx: &rusqlite::Transaction<'_>,
        client: &[u8; 32],
        at: i64,
        authenticated_github: bool,
    ) -> Result<()> {
        tx.execute("DELETE FROM lookups WHERE at<=?", [at.saturating_sub(3600)])?;
        let (count, oldest, newest): (i64, i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(min(at),0),coalesce(max(at),0) FROM lookups WHERE client=?",
            [client.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let (total, first): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(min(at),0) FROM lookups",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // `NETWORK-016`: tighten per-IP rate limits (4/hr unauthenticated, 6/hr authenticated)
        // and expand global cap to 4,000/hr when `FORT_FAUCET_GITHUB_TOKEN` is configured.
        let per_ip_cap = if authenticated_github { 6 } else { 4 };
        let global_cap = if authenticated_github { 4_000 } else { 48 };
        let mut retry = 0i64;
        if count > 0 {
            retry = newest.saturating_add(30).saturating_sub(at);
        }
        if count >= per_ip_cap {
            retry = retry.max(oldest.saturating_add(3600).saturating_sub(at));
        }
        if total >= global_cap {
            retry = retry.max(first.saturating_add(3600).saturating_sub(at));
        }
        if retry > 0 {
            return Err(Cooldown(u64::try_from(retry)?).into());
        }
        tx.execute(
            "INSERT INTO lookups(client,at) VALUES(?,?)",
            rusqlite::params![client.as_slice(), at],
        )?;
        Ok(())
    }

    pub(super) async fn verify(
        &self,
        client: &str,
        r: &Recipient,
        token: &str,
        link: &str,
    ) -> Result<Permit> {
        // `NETWORK-016`: validate gist URL & hex ID syntax BEFORE checking or reserving GitHub lookup quota!
        let (name, id) = gist_path(link)?;
        let (raw, expires) = self.check(r, token, now()?)?;
        let _slot = self.slots.try_acquire().map_err(|_| Cooldown(3))?;
        self.reserve_lookup(client, Sha256::digest(raw).into(), expires)
            .await?;
        let body = timeout(Duration::from_secs(7), self.lookup(id)).await??;
        let uid = owner(&body, name, id, &public_code(self.chain, &raw))?;
        let permit = self.permit(r, uid, &raw, expires);
        self.check_or_spend(&permit, false).await?;
        Ok(permit)
    }
    // Keep seconds compatible with existing journals. Round the starting
    // instant UP so the next claim cannot be admitted a fraction early.
    fn account_until(elapsed: Duration) -> u64 {
        elapsed.as_secs() + u64::from(elapsed.subsec_nanos() != 0) + ACCOUNT_SECONDS
    }

    // Recheck atomically immediately before submission. An ambiguous relay result
    // must leave the claim spent, even on writer restart.
    pub(super) async fn check_or_spend(&self, p: &Permit, spend: bool) -> Result<()> {
        let db = Arc::clone(&self.db);
        let (account, code, expires) = (p.account, p.code, p.expires);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = db.lock().map_err(|_| anyhow!("faucet store unavailable"))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let at = elapsed.as_secs();
            if at >= expires || at < expires.saturating_sub(TTL) {
                return Err(Invalid(INVALID).into());
            }
            for (i, key) in [code, account].iter().enumerate() {
                let until = u64::try_from(tx.query_row(
                    "SELECT coalesce(max(until),0) FROM spent WHERE key=?",
                    [key.as_slice()],
                    |r| r.get::<_, i64>(0),
                )?)?;
                if until > at {
                    if i == 0 {
                        return Err(Invalid(INVALID).into());
                    }
                    return Err(Cooldown(until - at).into());
                }
            }
            if spend {
                tx.execute("DELETE FROM spent WHERE until<=?", [i64::try_from(at)?])?;
                for (key, until) in [(code, expires), (account, Self::account_until(elapsed))] {
                    tx.execute(
                        "INSERT INTO spent(key,until) VALUES(?,?)",
                        rusqlite::params![key.as_slice(), i64::try_from(until)?],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn sample() -> Recipient {
        Recipient::Token([7; 32], None)
    }
    fn mem() -> Guard {
        Guard::open(Path::new(":memory:"), 4080).unwrap()
    }
    #[test]
    fn rejects_production_and_cross_network_proofs() {
        assert!(Guard::open(Path::new(":memory:"), crate::MAINNET_CHAIN_ID).is_err());
        let mut g = mem();
        let c = g.issue(&sample()).unwrap();
        g.chain = crate::FINAL_TESTNET_CHAIN_ID;
        assert!(g
            .check(
                &sample(),
                c["claim_token"].as_str().unwrap(),
                now().unwrap()
            )
            .is_err());
        assert!(g.issue(&sample()).unwrap()["code"]
            .as_str()
            .unwrap()
            .starts_with("fortitude-4314-"));
    }
    #[test]
    fn code_bound_to_asset_recipient_and_expiry() {
        let g = mem();
        let native = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[5; 32])
                .unwrap()
                .payment_address(),
        );
        for (r, other) in [(&sample(), &native), (&native, &sample())] {
            let c = g.issue(r).unwrap();
            let tok = c["claim_token"].as_str().unwrap();
            let (raw, exp) = g.check(r, tok, now().unwrap()).unwrap();
            assert_eq!(public_code(g.chain, &raw), c["code"]);
            assert!(g.check(other, tok, exp - 1).is_err());
            assert!(g.check(&Recipient::Token([8; 32], None), tok, exp - 1).is_err());
            assert!(g.check(r, tok, exp).is_err());
            assert!(g.check(r, tok, exp - TTL - 1).is_err());
            assert!(g.check(r, &public_code(g.chain, &raw), exp - 1).is_err());
            let mut changed = raw;
            changed[9] ^= 1;
            assert!(g.check(r, &hex::encode(changed), exp - 1).is_err());
        }
    }

    #[test]
    fn only_canonical_gist_and_one_public_file_for_matching_owner() {
        let (login, id) = gist_path("https://gist.github.com/Example-2/abcde").unwrap();
        for bad in [
            "http://gist.github.com/user/abcde",
            "https://example.org/user/abcde",
            "https://gist.github.com/user/abcde?x",
            "https://gist.github.com/user/abcde/other",
            "https://gist.github.com/user/..",
            "https://gist.github.com//abcde",
        ] {
            assert!(gist_path(bad).is_err());
        }
        let sample = json!({"owner":{"login":"example-2","id":42,"type":"User"},"id":"abcde","public":true,
            "files":{"fortitude.txt":{"content":"test code\n","truncated":false}}});
        let verify =
            |v: &serde_json::Value| owner(&serde_json::to_vec(v).unwrap(), login, id, "test code");
        assert_eq!(verify(&sample).unwrap(), 42);
        for (field, val) in [
            ("/files/fortitude.txt/content", json!("another code")),
            ("/public", json!(false)),
            ("/id", json!("ffabc")),
            ("/files/fortitude.txt/truncated", json!(true)),
            ("/owner/type", json!("Bot")),
            ("/owner/login", json!("other")),
            ("/owner/id", json!(0)),
        ] {
            let mut v = sample.clone();
            *v.pointer_mut(field).unwrap() = val;
            assert!(verify(&v).is_err());
        }
        let mut blank = sample.clone();
        blank["files"] = json!({"gistfile1.txt":{"content":"test code\r\n","truncated":false}});
        assert_eq!(verify(&blank).unwrap(), 42);
        for (field, val) in [
            ("/files/gistfile1.txt/content", json!("old code")),
            ("/files/gistfile1.txt/truncated", json!(true)),
            ("/public", json!(false)),
            ("/owner/login", json!("other")),
        ] {
            let mut bad = blank.clone();
            *bad.pointer_mut(field).unwrap() = val;
            assert!(verify(&bad).is_err());
        }
        blank["files"]["fortitude.txt"] = sample["files"]["fortitude.txt"].clone();
        assert!(verify(&blank).is_err());
        blank["files"] = json!({"other.txt":{"content":"test code","truncated":false}});
        assert!(verify(&blank).is_err());
        let mut copy = sample;
        copy["fork_of"] = json!({});
        assert!(verify(&copy).is_err());
    }

    #[tokio::test]
    async fn one_winner_durable_replay_account_and_asset_separation() {
        let path = std::env::temp_dir().join(format!(
            "fort-gist-{}.sqlite.faucet",
            hex::encode(random_bytes::<16>().unwrap())
        ));
        let g = Guard::open(&path, 4080).unwrap();
        let exp = now().unwrap() + TTL;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        {
            let db = g.db.lock().unwrap();
            let pragma = |q| db.query_row(q, [], |r| r.get::<_, String>(0)).unwrap();
            assert_eq!(pragma("PRAGMA journal_mode"), "delete");
            assert_eq!(pragma("PRAGMA locking_mode"), "exclusive");
            assert_eq!(
                db.query_row("PRAGMA busy_timeout", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                10000
            );
            assert_eq!(
                db.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                2
            );
        }
        {
            let contender = Connection::open(&path).unwrap();
            contender.busy_timeout(Duration::ZERO).unwrap();
            let err = contender.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
        }
        g.reserve_lookup("ip:client", [9; 32], exp).await.unwrap();
        let first = g.permit(&sample(), 77, &[1; 56], exp);
        let second = g.permit(&sample(), 77, &[2; 56], exp);
        let (a, b) = tokio::join!(
            g.check_or_spend(&first, true),
            g.check_or_spend(&second, true)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let spent = if a.is_ok() { [1; 56] } else { [2; 56] };
        drop(g);
        let g = Guard::connect(&path, 4080, Some("replacement")).unwrap();
        assert!(matches!(
            g.reserve_lookup("ip:client", [10; 32], exp)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Cooldown(_))
        ));
        assert!(matches!(
            g.reserve_lookup("ip:other", Sha256::digest(spent).into(), exp)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Invalid(_))
        ));
        let copied = g.permit(&sample(), 78, &spent, exp);
        assert!(g.check_or_spend(&copied, true).await.is_err());
        let next = g.permit(&Recipient::Token([9; 32], None), 77, &[3; 56], exp);
        assert!(matches!(
            g.check_or_spend(&next, false)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Cooldown(n)) if (1..=86_401).contains(n)
        ));
        let native = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[5; 32])
                .unwrap()
                .payment_address(),
        );
        let separate = g.permit(&native, 77, &[4; 56], exp);
        g.check_or_spend(&separate, true).await.unwrap();
        let alternate = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[7; 32])
                .unwrap()
                .payment_address(),
        );
        let same_user = g.permit(&alternate, 77, &[6; 56], exp);
        assert!(matches!(
            g.check_or_spend(&same_user, true)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Cooldown(_))
        ));
        let other_user = g.permit(&alternate, 78, &[7; 56], exp);
        g.check_or_spend(&other_user, true).await.unwrap();
        let stale = g.permit(&sample(), 90, &[5; 56], now().unwrap());
        assert!(g.check_or_spend(&stale, true).await.is_err());
        drop(g);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn replacement_requires_original_writer_and_intact_journal() {
        let path = std::env::temp_dir().join(format!(
            "fort-writer-{}",
            hex::encode(random_bytes::<16>().unwrap())
        ));
        let resume = || Guard::connect(&path, 4080, Some("original"));
        assert!(resume().is_err());
        assert!(!path.exists());
        let old = Guard::open(&path, 4080).unwrap();
        let key = old.key;
        drop(old);
        assert_eq!(resume().unwrap().key, key);
        assert!(Guard::connect(&path, 4080, Some("different")).is_err());
        assert!(Guard::connect(&path, 4314, Some("original")).is_err());
        assert_eq!(resume().unwrap().key, key);
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE identity_key SET key=zeroblob(32)", [])
            .unwrap();
        drop(db);
        assert!(resume().is_err());
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE identity_key SET key=?", [key.as_slice()])
            .unwrap();
        db.execute_batch("DROP TABLE spent").unwrap();
        drop(db);
        assert!(resume().is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn full_day_from_reservation_even_at_subsecond_boundary() {
        assert_eq!(Guard::account_until(Duration::from_secs(100)), 86_500);
        assert_eq!(Guard::account_until(Duration::new(100, 1)), 86_501);
        assert_eq!(
            Guard::account_until(Duration::new(100, 999_999_999)),
            86_501
        );
    }

    #[test]
    fn lookup_budget_bounds_failed_attempts_before_network_io() {
        let g = mem();
        let mut db = g.db.lock().unwrap();
        let mut charge = |client, at| -> Result<()> {
            let tx = db.transaction()?;
            Guard::admit_lookup(&tx, &[client; 32], at, false)?;
            tx.commit()?;
            Ok(())
        };
        charge(0, 5000).unwrap();
        assert!(matches!(
            charge(0, 5029).unwrap_err().downcast_ref(),
            Some(Cooldown(1))
        ));
        // `NETWORK-016`: unauthenticated per-IP cap is 4/hr (initial + 3 more).
        for i in 1..4 {
            charge(0, 5000 + i * 30).unwrap();
        }
        assert!(matches!(
            charge(0, 5200).unwrap_err().downcast_ref(),
            Some(Cooldown(3400))
        ));
        // Global unauthenticated cap is 48/hr (4 already recorded + 44 distinct clients).
        for i in 1..=44 {
            charge(i, 5200).unwrap();
        }
        assert!(matches!(
            charge(45, 5201).unwrap_err().downcast_ref(),
            Some(Cooldown(3399))
        ));
        charge(0, 8600).unwrap();
        assert_eq!(
            gist_path(" https://gist.github.com/Example/abcde/ ").unwrap(),
            ("Example", "abcde")
        );
    }

    #[tokio::test]
    async fn oauth_config_validation_and_shared_account_cooldown_journal() {
        // Redirect URI allowlist validation
        assert!(GithubOAuthConfig::validate_redirect_uris(&[]).is_err());
        assert!(GithubOAuthConfig::validate_redirect_uris(&[
            "http://fortitude.grexie.com/engineering/faucet/".into()
        ])
        .is_err());
        assert!(GithubOAuthConfig::validate_redirect_uris(&[
            "https://fortitude.grexie.com/engineering/faucet/?foo=bar".into()
        ])
        .is_err());
        assert!(GithubOAuthConfig::validate_redirect_uris(&[
            "https://fortitude.grexie.com/engineering/faucet/".into(),
            "https://fortitude.grexie.com/quickstart".into(),
        ])
        .is_ok());

        // RFC 4648 Section 10 standard Base64 test vectors (used for HTTP Basic token revocation)
        assert_eq!(base64_encode_standard(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode_standard(b"f"), "Zg==");
        assert_eq!(base64_encode_standard(b"fo"), "Zm8=");

        // User response parsing rejects bots / zero IDs
        assert_eq!(
            parse_github_user(br#"{"id":12345,"type":"User","login":"alice"}"#).unwrap(),
            12345
        );
        assert!(parse_github_user(br#"{"id":12345,"type":"Bot"}"#).is_err());
        assert!(parse_github_user(br#"{"id":0,"type":"User"}"#).is_err());

        // OAuth and Gist share the EXACT same HMAC account cooldown key per numeric GitHub UID & asset!
        let g = mem()
            .with_oauth_config(GithubOAuthConfig {
                client_id: "Ov23liTestClient".into(),
                client_secret: Zeroizing::new("test_secret_value".into()),
                redirect_uris: vec![
                    "https://fortitude.grexie.com/engineering/faucet/".into(),
                    "https://fortitude.grexie.com/quickstart".into(),
                ],
                device_flow_enabled: true,
                min_account_age_days: 0,
                require_oauth_state: false,
            })
            .unwrap();
        let exp = now().unwrap() + TTL;
        let native = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[9; 32])
                .unwrap()
                .payment_address(),
        );
        let oauth_permit = g.permit_for_oauth_uid(
            &native,
            999,
            oauth_code_digest(b"fortitude/faucet/oauth-code/v1:", "oauth_code_123456"),
            exp,
        );
        g.check_or_spend(&oauth_permit, true).await.unwrap();

        // Same GitHub UID trying again with a fresh OAuth code (or Gist permit) hits 24h cooldown!
        let second_oauth = g.permit_for_oauth_uid(
            &native,
            999,
            oauth_code_digest(b"fortitude/faucet/oauth-code/v1:", "oauth_code_789012"),
            exp,
        );
        assert!(matches!(
            g.check_or_spend(&second_oauth, false)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Cooldown(_))
        ));
        let gist_same_uid = g.permit(&native, 999, &[4; 56], exp);
        assert!(matches!(
            g.check_or_spend(&gist_same_uid, false)
                .await
                .unwrap_err()
                .downcast_ref(),
            Some(Cooldown(_))
        ));

        // Different asset (tFRC20) for the same GitHub UID has its own 24h timer.
        let token_permit = g.permit_for_oauth_uid(
            &sample(),
            999,
            oauth_code_digest(b"fortitude/faucet/oauth-code/v1:", "oauth_code_token_1"),
            exp,
        );
        g.check_or_spend(&token_permit, true).await.unwrap();

        // Replaying an already-spent OAuth code fails BEFORE hitting GitHub!
        let replay = g
            .verify_oauth_code(
                "127.0.0.1",
                &native,
                "oauth_code_123456",
                "https://fortitude.grexie.com/quickstart",
            )
            .await
            .err()
            .expect("expected replay error");
        assert!(matches!(replay.downcast_ref(), Some(Invalid(_))));

        // Disallowed redirect_uri fails locally BEFORE touching SQLite or GitHub!
        let bad_redir = g
            .verify_oauth_code(
                "127.0.0.1",
                &native,
                "fresh_code_123456",
                "https://evil.example/callback",
            )
            .await
            .err()
            .expect("expected bad redirect_uri error");
        assert!(matches!(bad_redir.downcast_ref(), Some(Invalid(_))));
    }

    #[tokio::test]
    async fn network_001_005_ipv6_64_collapse_github_age_pkce_state_and_malformed_code_gate() {
        // 1. NETWORK-001: IPv6 addresses in the same /64 collapse to the exact same rate-limit key!
        assert_eq!(
            normalize_client_ip_str("2001:db8:abcd:0012::1"),
            normalize_client_ip_str("2001:db8:abcd:0012:ffff:ffff:ffff:ffff")
        );
        assert_ne!(
            normalize_client_ip_str("2001:db8:abcd:0012::1"),
            normalize_client_ip_str("2001:db8:abcd:0013::1")
        );
        assert_eq!(normalize_client_ip_str("198.51.100.42"), "198.51.100.42");

        // 2. NETWORK-005: Minimum GitHub account age (>= 30 days default) rejects brand-new Sybil accounts!
        let now_secs = 1_760_000_000u64; // ~2025-10-09
        let young_user = br#"{"id":4242,"type":"User","created_at":"2025-10-01T00:00:00Z"}"#;
        let old_user = br#"{"id":4242,"type":"User","created_at":"2024-01-01T00:00:00Z"}"#;
        let missing_age = br#"{"id":4242,"type":"User"}"#;
        assert!(
            parse_github_user_with_age(young_user, 30, now_secs).is_err(),
            "NETWORK-005: 8-day-old GitHub account must fail 30-day age gate"
        );
        assert!(
            parse_github_user_with_age(missing_age, 30, now_secs).is_err(),
            "NETWORK-005: missing created_at must fail closed when min_age_days > 0"
        );
        assert_eq!(
            parse_github_user_with_age(old_user, 30, now_secs).unwrap(),
            4242
        );

        // 3. NETWORK-005: Server-signed OAuth `state` + PKCE S256 verification & single-use replay rejection!
        let g = mem()
            .with_oauth_config(GithubOAuthConfig {
                client_id: "Ov23liTestClient".into(),
                client_secret: Zeroizing::new("test_secret_value".into()),
                redirect_uris: vec!["https://fortitude.grexie.com/quickstart".into()],
                device_flow_enabled: true,
                min_account_age_days: 30,
                require_oauth_state: true,
            })
            .unwrap();
        let rcpt_a = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[7; 32])
                .unwrap()
                .payment_address(),
        );
        let rcpt_b = Recipient::Native(
            fort_crypto::ShieldedWallet::from_master_seed(&[8; 32])
                .unwrap()
                .payment_address(),
        );
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        let challenge = pkce_s256_challenge(verifier);
        let issued = g
            .issue_oauth_state(
                &rcpt_a,
                "https://fortitude.grexie.com/quickstart",
                Some(&challenge),
            )
            .unwrap();
        let state = issued["state"].as_str().unwrap().to_string();

        // Wrong recipient MUST fail!
        assert!(g
            .validate_and_consume_oauth_state(
                &rcpt_b,
                "https://fortitude.grexie.com/quickstart",
                &state,
                Some(verifier),
            )
            .await
            .is_err());
        // Wrong PKCE verifier MUST fail!
        assert!(g
            .validate_and_consume_oauth_state(
                &rcpt_a,
                "https://fortitude.grexie.com/quickstart",
                &state,
                Some("wrong_verifier_abcdefghijklmnopqrstuvwxyz0123456789"),
            )
            .await
            .is_err());
        // Correct recipient + verifier succeeds ONCE, then single-use replay MUST fail!
        g.validate_and_consume_oauth_state(
            &rcpt_a,
            "https://fortitude.grexie.com/quickstart",
            &state,
            Some(verifier),
        )
        .await
        .unwrap();
        assert!(
            g.validate_and_consume_oauth_state(
                &rcpt_a,
                "https://fortitude.grexie.com/quickstart",
                &state,
                Some(verifier),
            )
            .await
            .is_err(),
            "NETWORK-005: replaying consumed OAuth state nonce must fail"
        );

        // 4. NETWORK-001: Syntactically malformed OAuth code fails BEFORE consuming global quota!
        let bad_code = g
            .verify_oauth_code_with_state(
                "2001:db8:abcd:0012::1",
                &rcpt_a,
                "not valid!@#",
                "https://fortitude.grexie.com/quickstart",
                None,
                None,
            )
            .await
            .err()
            .expect("malformed OAuth code must be rejected");
        assert!(matches!(bad_code.downcast_ref(), Some(Invalid(_))));
    }
}
