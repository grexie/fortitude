//! Rate-Limited Fortitude Maranaia Testnet Faucet (`FORT` + `FIR1` Token Drips).
//!
//! Mounted ONLY on the public rate-limited RPC node when `--enable-faucet` is configured
//! (NEVER on root consensus validators or mainnet!).

mod gist;
use crate::node::FortNode;
use crate::types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
use anyhow::{anyhow, Result};
use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, PqKeypair,
    ShieldedPaymentAddress, ShieldedWallet, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RECENTLY_RELAYED_NULLIFIER_TTL: Duration = Duration::from_secs(10);

/// Domain label for `PQ-010` domain-separated faucet shielded wallet derivation.
pub const FAUCET_WALLET_KDF_DOMAIN: &[u8] = b"fort:faucet:wallet:v2:";

/// Derives the domain-separated `ShieldedWallet` used by the testnet faucet (`PQ-010`).
pub fn faucet_wallet_from_seed(seed32: &[u8; 32]) -> Result<ShieldedWallet> {
    ShieldedWallet::from_master_seed_domain_separated(seed32, FAUCET_WALLET_KDF_DOMAIN)
}

/// One verified submission per numeric GitHub user and asset per rolling 24h.
/// Both assets use 18 decimal places. Only the writer chooses the amounts.
pub const MAX_FORT_DRIP: u128 = 500_000_000_000_000_000;
pub const TFRC20_DRIP: u128 = 10_000_000_000_000_000_000;

fn token_transfer(owner_tag40: &[u8; 40]) -> Vec<u8> {
    // A reserve transfer specifies the amount in the call itself. Never use
    // the optional mint extension, even on deployments with a legacy rate.
    let mut payload = Vec::with_capacity(76);
    payload.extend_from_slice(&fort_crypto::fip4_selector("transfer(tag40,uint256)"));
    payload.extend_from_slice(owner_tag40);
    payload.extend_from_slice(&TFRC20_DRIP.to_le_bytes());
    payload.extend_from_slice(&[0; 16]); // high half of uint256 LE
    payload
}

#[derive(Debug, Clone)]
pub struct FaucetConfig {
    pub faucet_key: PqKeypair,
    /// Native base units. The writer caps even legacy configurations at MAX_FORT_DRIP.
    pub fort_drip_amount: u128,
    /// Deployed `FIR1` testnet token contract address (if configured at genesis).
    pub fir1_contract: Option<Address>,
    /// Per-recipient & per-IP cooldown window preventing faucet drainage.
    pub cooldown: Duration,
    /// Optional upstream consensus sync peer URLs (used when running `--role rpc`).
    pub upstream_sync_peers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FaucetRequest {
    /// Asset to request: `"FORT"` (default), `"FORT_SHIELDED"`, or `"FIR1"`.
    #[serde(default = "default_asset")]
    pub asset: String,
    /// Encoded `forts1:` recipient. Transparent addresses are never accepted.
    pub address: Option<String>,
    /// Optional `ft1...` Base36 `tag40`, 40-byte hex `tag40`, or legacy 32-byte raw tag hex (for `"FIR1"` anonymous token drip).
    #[serde(alias = "owner_tag40", alias = "tag40")]
    pub owner_tag_hex: Option<String>,
    /// Optional `ShieldedPaymentAddress` JSON (for `"FORT_SHIELDED"` unlinkable note drip).
    pub shielded_address: Option<ShieldedPaymentAddress>,
}

/// Both phases use the existing single-writer, rate-limited POST /faucet.
/// Do not derive Debug or reflect a claim token / OAuth code in an error.
#[derive(Deserialize)]
pub(crate) struct FaucetCommand {
    #[serde(flatten)]
    target: FaucetRequest,
    #[serde(default)]
    issue_code: bool,
    claim_token: Option<String>,
    gist_url: Option<String>,
    /// GitHub OAuth Authorization Code (`github-oauth-v1`).
    github_code: Option<String>,
    /// Exact redirect URI used in the GitHub OAuth authorize step (must be in allowlist).
    redirect_uri: Option<String>,
    /// Start a server-signed OAuth `state` (+ optional PKCE S256 challenge) session (`NETWORK-005`).
    #[serde(default)]
    github_oauth_start: bool,
    /// Optional server-signed `state` token returned by `github_oauth_start` (`NETWORK-005`).
    oauth_state: Option<String>,
    /// Optional PKCE S256 `code_challenge` bound into `state` during `github_oauth_start` (`NETWORK-005`).
    code_challenge: Option<String>,
    /// Optional PKCE `code_verifier` validated against `code_challenge` on completion (`NETWORK-005`).
    code_verifier: Option<String>,
    /// Start a GitHub OAuth Device Flow for CLI/terminal users (`github-oauth-v1`).
    #[serde(default)]
    github_device_start: bool,
    /// Claim with a GitHub OAuth Device Flow `device_code` (`github-oauth-v1`).
    github_device_code: Option<String>,
}

fn default_asset() -> String {
    "FORT_SHIELDED".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct FaucetResponse {
    pub ok: bool,
    pub asset: String,
    pub amount: String,
    pub tx_hash: Option<String>,
    pub note_leaf_index: Option<u64>,
    pub fir1_contract: Option<String>,
    pub message: String,
}

#[derive(Clone)]
pub struct TestnetFaucet {
    cfg: Arc<FaucetConfig>,
    guard: Option<Arc<gist::Guard>>,
    node: FortNode,
    p2p_handle: Option<crate::p2p_net::P2pHandle>,
    cooldowns: Arc<Mutex<HashMap<String, Instant>>>,
    recently_relayed_nullifiers: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    nonce_lock: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for TestnetFaucet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestnetFaucet")
            .field("faucet_addr", &self.cfg.faucet_key.address())
            .field("fir1_contract", &self.cfg.fir1_contract)
            .finish()
    }
}

/// Only these errors are safe to expose to an RPC caller.
#[derive(Debug)]
pub(crate) enum FaucetRejection {
    Invalid(&'static str),
    Unavailable(&'static str),
    Pending(&'static str),
    Cooldown(u64),
    ProofRequired,
    OAuthRequired,
}

impl std::fmt::Display for FaucetRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) | Self::Unavailable(message) | Self::Pending(message) => {
                f.write_str(message)
            }
            Self::ProofRequired => f.write_str("A GitHub gist code is required for this claim."),
            Self::OAuthRequired => {
                f.write_str("Sign in with GitHub to claim from the testnet faucet.")
            }
            Self::Cooldown(n) => write!(f, "faucet cooldown active, retry in {n}s"),
        }
    }
}
impl std::error::Error for FaucetRejection {}

enum Recipient {
    Native(ShieldedPaymentAddress),
    /// `(raw_tag32, optional_full_tag40_for_strict_checksum_verification)`
    Token([u8; 32], Option<[u8; 40]>),
}
impl FaucetRequest {
    fn recipient(self) -> Result<Recipient> {
        use FaucetRejection::Invalid;
        match self.asset.trim().to_ascii_uppercase().as_str() {
            "FORT_SHIELDED" | "SHIELDED" | "FORT" => {
                let address = match (self.shielded_address, self.address, self.owner_tag_hex) {
                    (Some(a), None, None) => a,
                    (None, Some(a), None) => ShieldedPaymentAddress::from_forts3(&a)
                        .map_err(|_| Invalid("Expected a valid FIP-118 ML-KEM-1024 forts3: shielded payment address (legacy forts2:/forts1: addresses are rejected on Protocol V16+)"))?,
                    _ => return Err(Invalid("Provide exactly one shielded FORT recipient").into()),
                };
                address.validate_active_v16_keys().map_err(|_| Invalid("invalid FIP-118 ML-KEM-1024 shielded_address"))?;
                Ok(Recipient::Native(address))
            }
            "FRC20" | "TFRC20" | "FIR1" | "TFIR1" => {
                if self.address.is_some() || self.shielded_address.is_some() {
                    return Err(Invalid("Provide only a tFRC20 holder tag").into());
                }
                let tag = self.owner_tag_hex.ok_or(Invalid(
                    "non-anonymous public FRC-20 drips are disabled at protocol v5+ (P0-14). Supply a contract-bound ft1... Base36 tag40 (or 32-byte raw tag hex)"
                ))?;
                let trimmed = tag.trim();
                if trimmed.len() == 65 && trimmed[..3].eq_ignore_ascii_case("ft1") {
                    let full = fort_crypto::decode_tag40_base36_unchecked(trimmed)
                        .map_err(|_| Invalid("invalid ft1... Base36 tag40 encoding"))?;
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&full[..32]);
                    if raw == [0u8; 32] {
                        return Err(Invalid("zero tag40 is not allowed").into());
                    }
                    return Ok(Recipient::Token(raw, Some(full)));
                }
                let clean = trimmed.strip_prefix("0x").unwrap_or(trimmed);
                if clean.len() == 80 {
                    let mut full = [0u8; 40];
                    hex::decode_to_slice(clean, &mut full)
                        .map_err(|_| Invalid("invalid 40-byte hex tag40"))?;
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&full[..32]);
                    if raw == [0u8; 32] {
                        return Err(Invalid("zero tag40 is not allowed").into());
                    }
                    return Ok(Recipient::Token(raw, Some(full)));
                }
                let mut owner = [0u8; 32];
                hex::decode_to_slice(clean, &mut owner)
                    .map_err(|_| Invalid("owner_tag_hex must be a ft1... Base36 tag40, 40-byte hex tag40, or 32-byte hex tag"))?;
                if owner == [0u8; 32] {
                    return Err(Invalid("zero owner tag is not allowed").into());
                }
                Ok(Recipient::Token(owner, None))
            }
            _ => Err(Invalid("unsupported faucet asset. Use FORT_SHIELDED or FRC20").into()),
        }
    }
}

// Validate first and reserve both keys under one lock. A denied attempt
// must not extend the other cooldown. Aliases use the same canonical key.
fn available(map:&HashMap<String, Instant>, keys:&[String;2], now:Instant, limit:Duration) -> Result<()> {
    if let Some(wait) = keys.iter().filter_map(|k| map.get(k))
        .map(|prev|limit.saturating_sub(now.saturating_duration_since(*prev))).max() {
        if !wait.is_zero() {
            let seconds = wait.as_secs().saturating_add(u64::from(wait.subsec_nanos()!=0));
            return Err(FaucetRejection::Cooldown(seconds).into());
        }
    }
    Ok(())
}

fn reserve(map:&mut HashMap<String, Instant>, keys:[String;2], now:Instant, limit:Duration) -> Result<()> {
    available(map,&keys,now,limit)?;
    if map.len()>=50_000 {
        map.retain(|_,ts|now.saturating_duration_since(*ts)<limit);
        if map.len()>=50_000 {
            return Err(anyhow!("faucet at capacity"));
        }
    }
    for key in keys {map.insert(key,now);}
    Ok(())
}

impl Recipient {
    fn keys(&self, client: &str) -> [String; 2] {
        match self {
            Self::Native(pay) => [format!("ip:{client}:FORT_SHIELDED"),format!("shielded:{}",pay.display_id.to_bech32m())],
            Self::Token(tag, _) => [format!("ip:{client}:FRC20"),format!("frc20:{}",hex::encode(tag))],
        }
    }
}

impl TestnetFaucet {
    pub fn new(node: FortNode, mut cfg: FaucetConfig) -> Self {
        cfg.fort_drip_amount = cfg.fort_drip_amount.min(MAX_FORT_DRIP);
        Self {
            cfg: Arc::new(cfg),
            guard: None,
            node,
            p2p_handle: None,
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
            recently_relayed_nullifiers: Arc::new(Mutex::new(HashMap::new())),
            nonce_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn with_p2p_handle(mut self, p2p: crate::p2p_net::P2pHandle) -> Self {
        self.p2p_handle = Some(p2p);
        self
    }

    pub fn with_gist_verification(mut self, path: &std::path::Path) -> Result<Self> {
        self.guard = Some(Arc::new(gist::Guard::open(path,self.node.chain_id())?));
        Ok(self)
    }

    pub fn resume_gist_verification(mut self, path: &std::path::Path) -> Result<Self> {
        let address = self.cfg.faucet_key.address().to_bech32m();
        self.guard = Some(Arc::new(gist::Guard::connect(path, self.node.chain_id(), Some(&address))?));
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn with_github_oauth_for_test(
        mut self,
        path: &std::path::Path,
        client_id: &str,
        client_secret: &str,
        redirect_uris: Vec<String>,
        device_flow_enabled: bool,
    ) -> Result<Self> {
        let guard = gist::Guard::open(path, self.node.chain_id())?.with_oauth_config(
            gist::GithubOAuthConfig {
                client_id: client_id.to_string(),
                client_secret: zeroize::Zeroizing::new(client_secret.to_string()),
                redirect_uris,
                device_flow_enabled,
                min_account_age_days: 30,
                require_oauth_state: false,
            },
        )?;
        self.guard = Some(Arc::new(guard));
        Ok(self)
    }

    fn deployed_fir1_contract(&self) -> Result<Address> {
        let addr = self
            .cfg
            .fir1_contract
            .ok_or_else(|| FaucetRejection::Unavailable("tFRC20 unavailable"))?;
        let has_code = self
            .node
            .get_account(&addr)
            .ok()
            .and_then(|acct| acct.code_hash)
            .is_some();
        if !has_code {
            return Err(
                FaucetRejection::Unavailable("tFRC20 contract is not deployed on-chain").into(),
            );
        }
        Ok(addr)
    }

    pub(crate) async fn rpc_claim(&self, client: &str, cmd: FaucetCommand) -> Result<serde_json::Value> {
        let guard = self.guard.as_deref().ok_or_else(|| anyhow!("no faucet verifier"))?;
        let recipient = cmd.target.recipient()?;
        if let Recipient::Token(_, ref maybe_tag40) = recipient {
            let contract = self.deployed_fir1_contract()?;
            if let Some(full_tag40) = maybe_tag40 {
                if !fort_crypto::verify_tag40_nonzero(full_tag40, self.node.chain_id(), contract) {
                    return Err(FaucetRejection::Invalid(
                        "tag40 checksum does not match this chain and tFRC20 contract",
                    )
                    .into());
                }
            }
        }
        if guard.oauth_config().is_some() {
            if cmd.issue_code || cmd.claim_token.is_some() || cmd.gist_url.is_some() {
                return Err(FaucetRejection::Invalid(
                    "Faucet now uses GitHub login. Sign in with GitHub on fortitude.grexie.com/engineering/faucet/ or /quickstart.",
                )
                .into());
            }
            if cmd.github_oauth_start {
                let redirect_uri = cmd
                    .redirect_uri
                    .as_deref()
                    .ok_or(FaucetRejection::Invalid("redirect_uri is required"))?;
                available(
                    &self.cooldowns.lock().unwrap(),
                    &recipient.keys(client),
                    Instant::now(),
                    self.cfg.cooldown,
                )?;
                return guard.issue_oauth_state(
                    &recipient,
                    redirect_uri,
                    cmd.code_challenge.as_deref(),
                );
            }
            if cmd.github_device_start {
                available(
                    &self.cooldowns.lock().unwrap(),
                    &recipient.keys(client),
                    Instant::now(),
                    self.cfg.cooldown,
                )?;
                return guard.start_device_flow(client).await;
            }
            if let Some(device_code) = cmd.github_device_code {
                available(
                    &self.cooldowns.lock().unwrap(),
                    &recipient.keys(client),
                    Instant::now(),
                    self.cfg.cooldown,
                )?;
                let permit = guard
                    .verify_device_code(client, &recipient, &device_code)
                    .await?;
                let result = self.dispense(client, recipient, Some(permit)).await?;
                return Ok(serde_json::to_value(result)?);
            }
            if let (Some(code), Some(redirect_uri)) = (cmd.github_code, cmd.redirect_uri) {
                available(
                    &self.cooldowns.lock().unwrap(),
                    &recipient.keys(client),
                    Instant::now(),
                    self.cfg.cooldown,
                )?;
                let permit = guard
                    .verify_oauth_code_with_state(
                        client,
                        &recipient,
                        &code,
                        &redirect_uri,
                        cmd.oauth_state.as_deref(),
                        cmd.code_verifier.as_deref(),
                    )
                    .await?;
                let result = self.dispense(client, recipient, Some(permit)).await?;
                return Ok(serde_json::to_value(result)?);
            }
            return Err(FaucetRejection::OAuthRequired.into());
        }

        match (cmd.issue_code, cmd.claim_token, cmd.gist_url) {
            (true, None, None) => guard.issue(&recipient),
            (false, Some(token), Some(link)) => {
                // Reject a known cooldown before consuming shared GitHub capacity.
                // Recheck and reserve atomically after verification in dispense.
                available(&self.cooldowns.lock().unwrap(), &recipient.keys(client),
                          Instant::now(), self.cfg.cooldown)?;
                let permit = guard.verify(client, &recipient, &token, &link).await?;
                let result = self.dispense(client, recipient, Some(permit)).await?;
                Ok(serde_json::to_value(result)?)
            }
            _ => Err(FaucetRejection::ProofRequired.into()),
        }
    }

    pub fn info(&self) -> serde_json::Value {
        let code_hash_hex = self
            .cfg
            .fir1_contract
            .and_then(|addr| self.node.get_account(&addr).ok())
            .and_then(|acct| acct.code_hash)
            .map(hex::encode);
        let frc20_enabled = code_hash_hex.is_some();
        let oauth = self.guard.as_deref().and_then(gist::Guard::oauth_config);
        let verification = if oauth.is_some() {
            "github-oauth-v1"
        } else {
            "github-gist-v1"
        };
        let mut out = serde_json::json!({
            "enabled": self.guard.is_some(),
            "verification": verification,
            "code_ttl_seconds": gist::TTL,
            "github_account_cooldown_seconds": gist::ACCOUNT_SECONDS,
            "network": format!("fortitude-testnet-v{}", env!("CARGO_PKG_VERSION")),
            "version": env!("CARGO_PKG_VERSION"),
            "chain_id": self.node.chain_id(),
            "protocol_version": self.node.active_protocol_params(self.node.latest_height() + 1).protocol_version,
            "shielded_only": self.node.active_protocol_params(self.node.latest_height() + 1).shielded_only,
            "shielded_faucet_enabled": self.guard.is_some(),
            "public_faucet_disabled": true,
            "shielded_verifier": "plonky3-koalabear-poseidon2-v3",
            "faucet_address": self.cfg.faucet_key.address().to_bech32m(),
            "fort_drip_amount": self.cfg.fort_drip_amount.to_string(),
            "frc20_enabled": frc20_enabled,
            "frc20_drip_amount": frc20_enabled.then(|| TFRC20_DRIP.to_string()),
            "frc20_contract": self.cfg.fir1_contract.map(|a| a.to_bech32m()),
            "frc20_code_hash": code_hash_hex,
            "fir1_contract": self.cfg.fir1_contract.map(|a| a.to_bech32m()),
            "cooldown_seconds": self.cfg.cooldown.as_secs(),
        });
        if let Some(cfg) = oauth {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "github_oauth_client_id".into(),
                    serde_json::Value::String(cfg.client_id.clone()),
                );
                obj.insert(
                    "github_oauth_authorize_url".into(),
                    serde_json::Value::String(gist::GITHUB_OAUTH_AUTHORIZE_URL.into()),
                );
                obj.insert(
                    "github_oauth_redirect_uris".into(),
                    serde_json::json!(cfg.redirect_uris),
                );
                obj.insert(
                    "github_device_flow_enabled".into(),
                    serde_json::Value::Bool(cfg.device_flow_enabled),
                );
            }
        }
        out
    }

    fn check_and_record_cooldown(&self, ip:String, target:String) -> Result<()> {
        let mut map = self.cooldowns.lock().unwrap();
        reserve(&mut map,[ip,target],Instant::now(),self.cfg.cooldown)
    }

    pub async fn drip(&self, client_ip: &str, req: FaucetRequest) -> Result<FaucetResponse> {
        // Unmounted, local acceptance fixtures only. The HTTP path always
        // enters rpc_claim and refuses to run without a persistent guard.
        if self.guard.is_some() { return Err(FaucetRejection::ProofRequired.into()); }
        self.dispense(client_ip, req.recipient()?, None).await
    }

    fn active_relayed_nullifiers(&self) -> HashSet<[u8; 32]> {
        let now = Instant::now();
        let mut map = self.recently_relayed_nullifiers.lock().unwrap();
        map.retain(|_, ts| now.saturating_duration_since(*ts) < RECENTLY_RELAYED_NULLIFIER_TTL);
        map.keys().copied().collect()
    }

    fn mark_relayed_nullifier(&self, nf: [u8; 32]) {
        let now = Instant::now();
        let mut map = self.recently_relayed_nullifiers.lock().unwrap();
        map.retain(|_, ts| now.saturating_duration_since(*ts) < RECENTLY_RELAYED_NULLIFIER_TTL);
        map.insert(nf, now);
    }

    /// Finds the newest unspent shielded treasury note owned by `faucet_wallet` with `value >= min_value`
    /// by binary-searching the latest leaf index and paginating backwards in bounded chunks (`[NODE-M07]`),
    /// skipping any recently relayed nullifiers (`[FAUCET-01]`) so concurrent drips rotate across treasury notes.
    fn select_unspent_treasury_note(
        node: &FortNode,
        faucet_wallet: &ShieldedWallet,
        min_value: u128,
        skip_nullifiers: &HashSet<[u8; 32]>,
    ) -> Result<(u64, fort_crypto::ShieldedNote, [u8; 32])> {
        const PAGE: u64 = 1000;
        if node.list_notes(0, 1)?.is_empty() {
            return Err(anyhow!(
                "shielded faucet treasury note currently settling; retry in 1 second"
            ));
        }
        // Exponential + binary search for the highest leaf_index present in O(log N) indexed queries.
        let mut lo = 0u64;
        let mut hi = 1u64;
        while !node.list_notes(hi, 1)?.is_empty() {
            lo = hi;
            hi = hi.saturating_mul(2);
            if hi == u64::MAX {
                break;
            }
        }
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if node.list_notes(mid, 1)?.is_empty() {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let mut page_end = lo.saturating_add(1);
        while page_end > 0 {
            let page_start = page_end.saturating_sub(PAGE);
            let limit = (page_end - page_start) as usize;
            let notes = node.list_notes(page_start, limit)?;
            for rec in notes.iter().rev() {
                if let Some(note) =
                    faucet_wallet.try_open_note(&rec.commitment, &rec.encrypted_note)
                {
                    let nf = faucet_wallet.nullifier_for(&note);
                    if note.value >= min_value
                        && !skip_nullifiers.contains(&nf)
                        && !node.provider().has_nullifier(&nf)?
                    {
                        return Ok((rec.leaf_index, note, nf));
                    }
                }
            }
            page_end = page_start;
        }
        Err(anyhow!(
            "shielded faucet treasury note currently settling; retry in 1 second"
        ))
    }

    async fn dispense(&self, client_ip: &str, recipient: Recipient, permit: Option<gist::Permit>) -> Result<FaucetResponse> {
        if matches!(recipient, Recipient::Token(_, _)) {
            self.deployed_fir1_contract()?;
        }
        let [ip, target] = recipient.keys(client_ip);
        // Check cooldown BEFORE scanning/locking, but record it ONLY after note selection succeeds (`[NODE-M07]`)!
        available(
            &self.cooldowns.lock().unwrap(),
            &[ip.clone(), target.clone()],
            Instant::now(),
            self.cfg.cooldown,
        )?;
        match recipient {
            Recipient::Native(pay_addr) => {
                let seed32: [u8; 32] = self
                    .cfg
                    .faucet_key
                    .seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("faucet key must have a 32-byte seed for shielded treasury"))?;
                let faucet_wallet = faucet_wallet_from_seed(&seed32)?;
                let legacy_wallet = ShieldedWallet::from_master_seed(&seed32)?;

                let _guard = self.nonce_lock.lock().await;
                let gas_limit: u64 = 200_000;
                let next_params = self
                    .node
                    .active_protocol_params(self.node.latest_height().saturating_add(1));
                let base_fee = self.node.effective_base_fee_for(None);
                let fee: u128 = if next_params.fixed_resource_fees {
                    crate::economics::fixed_base_fee(crate::economics::Operation::ShieldedTransfer)?
                } else {
                    base_fee.saturating_mul(gas_limit as u128).max(5_000_000)
                };
                let gas_price: u128 = base_fee.max(100);
                let needed = self.cfg.fort_drip_amount.saturating_add(fee);
                let skip_nfs = self.active_relayed_nullifiers();
                let node_c = self.node.clone();
                let wallet_c = faucet_wallet.clone();
                let legacy_c = legacy_wallet.clone();
                let (spending_wallet, spend_note, nf0, merkle_path) =
                    tokio::task::spawn_blocking(move || {
                        let (active_wallet, leaf_idx, spend_note, nf0) =
                            match Self::select_unspent_treasury_note(
                                &node_c, &wallet_c, needed, &skip_nfs,
                            ) {
                                Ok((idx, note, nf)) => (wallet_c, idx, note, nf),
                                Err(_) => {
                                    // Migrate any pre-v0.8.7 legacy treasury note into the domain-separated wallet.
                                    let (idx, note, nf) = Self::select_unspent_treasury_note(
                                        &node_c, &legacy_c, needed, &skip_nfs,
                                    )?;
                                    (legacy_c, idx, note, nf)
                                }
                            };
                        let merkle_path = node_c
                            .note_merkle_path(leaf_idx)?
                            .ok_or_else(|| anyhow!("missing Merkle path for treasury leaf {leaf_idx}"))?;
                        Ok::<_, anyhow::Error>((active_wallet, spend_note, nf0, merkle_path))
                    })
                    .await
                    .map_err(|e| anyhow!("faucet note selection task failed: {e}"))??;

                self.check_and_record_cooldown(ip, target)?;

                let drip_amount = self.cfg.fort_drip_amount;
                let chain_id = self.node.chain_id();
                let genesis_hash = self.node.genesis_hash();
                let protocol_version = next_params.protocol_version;
                let change_addr = faucet_wallet.payment_address();
                let env = tokio::task::spawn_blocking(move || {
                    // Derive anchor_root directly from `(merkle_path, commitment)` to avoid block-commit race (`[NODE-M07]`).
                    let anchor_root = merkle_path.compute_root(&spend_note.commitment());
                    let change = spend_note.value - needed;

                    let (out_recip, enc_recip) = EncryptedNote::seal(
                        &pay_addr,
                        drip_amount,
                        NATIVE_FORT_ASSET_ID,
                        b"fortitude-v0.5.0-shielded-faucet",
                    )?;
                    let (out_change, enc_change) = if change > 0 {
                        EncryptedNote::seal(
                            &change_addr,
                            change,
                            NATIVE_FORT_ASSET_ID,
                            b"faucet-treasury-change",
                        )?
                    } else {
                        EncryptedNote::seal_decoy()?
                    };
                    // PRIVACY-007: Randomize recipient/change output slot positions uniformly.
                    let ([(out0, enc0), (out1, enc1)], _) = fort_crypto::randomize_output_pair(
                        (out_recip, enc_recip),
                        (out_change, enc_change),
                    )?;

                    let (dummy_sw, nf1) = spending_wallet.dummy_spend()?;
                    let val_blinding = random_bytes::<32>()?;
                    let val_cm = compute_value_commitment(0, &val_blinding);
                    let tag_salt = random_bytes::<32>()?;
                    let caller_tag =
                        spending_wallet.derive_caller_tag(&Address::ZERO, Some(tag_salt));

                    let body = TxBody {
                        chain_id,
                        gas_limit,
                        gas_price,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Shielded(ShieldedTxBody {
                            anchor_root,
                            nullifiers: vec![nf0, nf1],
                            output_commitments: vec![out0.commitment(), out1.commitment()],
                            encrypted_notes: vec![enc0, enc1],
                            attached_value_commitment: val_cm,
                            disclosed_value: None,
                            has_mode_b_deposit: false,
                            fee,
                            caller_tag,
                            target_contract: None,
                            deploy_salt: None,
                            payload: vec![],
                            fee_sponsor: None,
                        }),
                    };
                    let pub_inputs = body
                        .shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
                        .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
                    let proof = StarkShieldedEngine::prove_for_protocol(
                        &spending_wallet,
                        &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                        &[out0, out1],
                        0,
                        &val_blinding,
                        Some(tag_salt),
                        &pub_inputs,
                        protocol_version,
                    )?;
                    Ok::<_, anyhow::Error>(TxEnvelope {
                        body,
                        witness: TxWitness::Shielded(proof),
                    })
                })
                .await
                .map_err(|e| anyhow!("faucet STARK proving task failed: {e}"))??;

                let hash = self.submit_or_relay(env, permit).await?;
                self.mark_relayed_nullifier(nf0);
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FORT_SHIELDED".into(),
                    amount: self.cfg.fort_drip_amount.to_string(),
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: self.cfg.fir1_contract.map(|a| a.to_bech32m()),
                    message: "Submitted canonical KoalaBear + Poseidon2 PQ FRI STARK shielded FORT drip".into(),
                })
            }
            Recipient::Token(owner_tag, maybe_tag40) => {
                let contract = self.deployed_fir1_contract()?;
                let chain_id_check = self.node.chain_id();
                let owner_tag40 = if let Some(full) = maybe_tag40 {
                    if !fort_crypto::verify_tag40_nonzero(&full, chain_id_check, contract) {
                        return Err(FaucetRejection::Invalid(
                            "tag40 checksum does not match this chain and tFRC20 contract",
                        )
                        .into());
                    }
                    full
                } else {
                    fort_crypto::derive_tag40(owner_tag, chain_id_check, contract)
                };

                let payload = token_transfer(&owner_tag40);

                let seed32: [u8; 32] = self
                    .cfg
                    .faucet_key
                    .seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("faucet key must have a 32-byte seed for shielded treasury"))?;
                let faucet_wallet = faucet_wallet_from_seed(&seed32)?;
                let legacy_wallet = ShieldedWallet::from_master_seed(&seed32)?;

                let _guard = self.nonce_lock.lock().await;
                let gas_limit: u64 = 1_500_000;
                let next_params = self
                    .node
                    .active_protocol_params(self.node.latest_height().saturating_add(1));
                let base_fee = self.node.effective_base_fee_for(Some(contract));
                let fee: u128 = if next_params.fixed_resource_fees {
                    crate::economics::fixed_base_fee(crate::economics::Operation::ContractCall {
                        fuel_limit: gas_limit,
                    })?
                } else {
                    base_fee.saturating_mul(gas_limit as u128).max(20_000_000)
                };
                let gas_price: u128 = base_fee.max(100);
                let skip_nfs = self.active_relayed_nullifiers();
                let node_c = self.node.clone();
                let wallet_c = faucet_wallet.clone();
                let legacy_c = legacy_wallet.clone();
                let (spending_wallet, spend_note, nf0, merkle_path) =
                    tokio::task::spawn_blocking(move || {
                        let (active_wallet, leaf_idx, spend_note, nf0) =
                            match Self::select_unspent_treasury_note(
                                &node_c, &wallet_c, fee, &skip_nfs,
                            ) {
                                Ok((idx, note, nf)) => (wallet_c, idx, note, nf),
                                Err(_) => {
                                    let (idx, note, nf) = Self::select_unspent_treasury_note(
                                        &node_c, &legacy_c, fee, &skip_nfs,
                                    )?;
                                    (legacy_c, idx, note, nf)
                                }
                            };
                        let merkle_path = node_c
                            .note_merkle_path(leaf_idx)?
                            .ok_or_else(|| anyhow!("missing Merkle path for treasury leaf {leaf_idx}"))?;
                        Ok::<_, anyhow::Error>((active_wallet, spend_note, nf0, merkle_path))
                    })
                    .await
                    .map_err(|e| anyhow!("faucet note selection task failed: {e}"))??;

                let caller_tag = spending_wallet.derive_caller_tag(&contract, None);
                // The deployed token treats self transfers as successful no-ops.
                if caller_tag == owner_tag {
                    return Err(FaucetRejection::Invalid("Choose a different tFRC20 recipient").into());
                }

                self.check_and_record_cooldown(ip, target)?;

                let chain_id = self.node.chain_id();
                let genesis_hash = self.node.genesis_hash();
                let protocol_version = next_params.protocol_version;
                let change_addr = faucet_wallet.payment_address();
                let tx = tokio::task::spawn_blocking(move || {
                    let anchor_root = merkle_path.compute_root(&spend_note.commitment());
                    let change = spend_note.value - fee;
                    let (out_change, enc_change) = if change > 0 {
                        EncryptedNote::seal(
                            &change_addr,
                            change,
                            NATIVE_FORT_ASSET_ID,
                            b"faucet-frc20-change",
                        )?
                    } else {
                        EncryptedNote::seal_decoy()?
                    };
                    let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;
                    // PRIVACY-007: Randomize change/decoy output slot positions uniformly.
                    let ([(out0, enc0), (out1, enc1)], _) = fort_crypto::randomize_output_pair(
                        (out_change, enc_change),
                        (out_decoy, enc_decoy),
                    )?;
                    let (dummy_sw, nf1) = spending_wallet.dummy_spend()?;
                    let val_blinding = random_bytes::<32>()?;
                    let val_cm = compute_value_commitment(0, &val_blinding);

                    let body = TxBody {
                        chain_id,
                        gas_limit,
                        gas_price,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Shielded(ShieldedTxBody {
                            anchor_root,
                            nullifiers: vec![nf0, nf1],
                            output_commitments: vec![out0.commitment(), out1.commitment()],
                            encrypted_notes: vec![enc0, enc1],
                            attached_value_commitment: val_cm,
                            disclosed_value: None,
                            has_mode_b_deposit: false,
                            fee,
                            caller_tag,
                            target_contract: Some(contract),
                            deploy_salt: None,
                            payload,
                            fee_sponsor: None,
                        }),
                    };
                    let pub_inputs = body
                        .shielded_public_inputs_for_protocol(genesis_hash, protocol_version)
                        .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
                    let proof = StarkShieldedEngine::prove_for_protocol(
                        &spending_wallet,
                        &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                        &[out0, out1],
                        0,
                        &val_blinding,
                        None,
                        &pub_inputs,
                        protocol_version,
                    )?;
                    Ok::<_, anyhow::Error>(TxEnvelope {
                        body,
                        witness: TxWitness::Shielded(proof),
                    })
                })
                .await
                .map_err(|e| anyhow!("faucet STARK proving task failed: {e}"))??;

                let hash = self.submit_or_relay(tx, permit).await?;
                self.mark_relayed_nullifier(nf0);
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FRC20".into(),
                    amount: TFRC20_DRIP.to_string(),
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: Some(contract.to_bech32m()),
                    message: "Submitted shielded tFRC20 reserve transfer".into(),
                })
            }
        }
    }

    async fn submit_or_relay(&self, tx: TxEnvelope, permit: Option<gist::Permit>) -> Result<[u8; 32]> {
        match (&self.guard, permit) {
            (Some(guard), Some(permit)) => guard.check_or_spend(&permit, true).await?,
            (None, None) => {}
            _ => return Err(FaucetRejection::ProofRequired.into()),
        }
        if !self.cfg.upstream_sync_peers.is_empty() {
            let mut last_err = anyhow!("no upstream consensus peer accepted tx");
            for peer in &self.cfg.upstream_sync_peers {
                match crate::sync::relay_tx_to_peer(peer, &tx).await {
                    Ok(h) => return Ok(h),
                    Err(e) => last_err = e,
                }
            }
            return Err(last_err);
        }
        if let Some(ref p2p) = self.p2p_handle {
            self.node.validate_tx_for_admission(&tx)?;
            let h = tx.tx_hash();
            anyhow::ensure!(
                p2p.broadcast_tx(&tx) > 0,
                "no connected P2P consensus peers to relay faucet tx"
            );
            self.node.notify_relayed_pending_tx(h);
            return Ok(h);
        }
        self.node.submit_tx(tx)
    }
}

#[test]
fn cooldown_reservations_are_atomic_and_rounded_up() {
    let mut map=HashMap::new();
    let now=Instant::now();
    let mut claim=|ip: &str, tag: &str, ms| reserve(&mut map,[ip.into(),tag.into()],
        now+Duration::from_millis(ms),Duration::from_secs(30));
    claim("a","tag",0).unwrap();
    for (ms,expected) in [(1,30),(1000,29),(29999,1)] {
        let e=claim("b","tag",ms).unwrap_err();
        assert!(matches!(e.downcast_ref(),Some(FaucetRejection::Cooldown(n)) if *n==expected));
    }
    claim("b","other",29999).unwrap();
    claim("a","tag",30000).unwrap();
}

#[test]
fn invalid_faucet_inputs_are_validation_errors() {
    for (asset,tag) in [("FORT",None),("FRC20",None),("FRC20",Some("xyz")),("FRC20",Some("01")),("other",None)] {
        let req=FaucetRequest {asset:asset.into(),owner_tag_hex:tag.map(str::to_owned),address:None,shielded_address:None};
        let error=req.recipient().err().unwrap();
        assert!(matches!(error.downcast_ref(),Some(FaucetRejection::Invalid(_))));
    }
}

#[test]
fn token_drip_is_an_exact_transfer_with_no_mint() {
    let tag40 = fort_crypto::derive_tag40([7; 32], 4314, Address([0x42; 32]));
    let call = token_transfer(&tag40);
    assert_eq!(call.len(), 76);
    assert_eq!(&call[..4], &[0x09, 0x83, 0xa4, 0x8d]);
    assert_eq!(&call[4..44], &tag40);
    assert_eq!(&call[44..60], &(10 * 10u128.pow(18)).to_le_bytes());
    assert_eq!(&call[60..], &[0; 16]);
    assert_eq!(MAX_FORT_DRIP * 2, 10u128.pow(18));
}

#[test]
fn faucet_accepts_checksummed_forts3_and_rejects_legacy_forts2_and_forts1() {
    let wallet = ShieldedWallet::from_master_seed(&[42u8; 32]).unwrap();
    let pay_addr = wallet.payment_address();
    let forts3 = pay_addr.to_forts3().unwrap();
    assert!(forts3.starts_with("forts3:"));
    let req3 = FaucetRequest {
        asset: "FORT_SHIELDED".into(),
        address: Some(forts3.clone()),
        owner_tag_hex: None,
        shielded_address: None,
    };
    match req3.recipient().unwrap() {
        Recipient::Native(parsed) => assert_eq!(parsed, pay_addr),
        _ => panic!("expected native recipient"),
    }

    // Corrupted forts3 checksum must be rejected
    let mut bad = forts3.into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
    let bad_req = FaucetRequest {
        asset: "FORT_SHIELDED".into(),
        address: Some(String::from_utf8(bad).unwrap()),
        owner_tag_hex: None,
        shielded_address: None,
    };
    assert!(bad_req.recipient().is_err());

    // Legacy forts2 / forts1 ML-KEM-768 addresses MUST be rejected under FIP-118!
    let legacy_wallet =
        ShieldedWallet::from_master_seed_with_kem(&[42u8; 32], fort_crypto::KemAlg::MlKem768)
            .unwrap();
    let legacy_addr = legacy_wallet.payment_address();
    for legacy in [legacy_addr.to_forts2().unwrap(), legacy_addr.to_forts1().unwrap()] {
        let req_old = FaucetRequest {
            asset: "FORT_SHIELDED".into(),
            address: Some(legacy),
            owner_tag_hex: None,
            shielded_address: None,
        };
        assert!(req_old.recipient().is_err());
    }
}

#[tokio::test]
async fn live001_faucet_rejects_frc20_when_contract_has_no_deployed_code_on_chain() {
    use crate::node::NodeConfig;
    use crate::rpc::{start_rpc_server, RpcQueueConfig};
    use fort_crypto::SigAlg;
    use fort_state::{Account, MemoryStateProvider, StateProvider, StateWriteBatch};
    use fort_vm::FortVm;
    use http_body_util::{BodyExt, Full};

    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(
        NodeConfig::shared_network_default().unwrap(),
        provider.clone(),
        FortVm::with_defaults().unwrap(),
    );
    let fir1_addr = Address([0x42; 32]);
    let faucet = TestnetFaucet::new(
        node.clone(),
        FaucetConfig {
            faucet_key: PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
            fort_drip_amount: MAX_FORT_DRIP,
            fir1_contract: Some(fir1_addr),
            cooldown: Duration::from_secs(30),
            upstream_sync_peers: vec![],
        },
    )
    .with_gist_verification(std::path::Path::new(":memory:"))
    .unwrap();

    // Before code is deployed on-chain, /faucet/info must report frc20_enabled=false and null drip/code_hash.
    let info_undeployed = faucet.info();
    assert_eq!(info_undeployed["frc20_enabled"], false);
    assert!(info_undeployed["frc20_drip_amount"].is_null());
    assert!(info_undeployed["frc20_code_hash"].is_null());
    assert_eq!(info_undeployed["frc20_contract"], fir1_addr.to_bech32m());

    let srv = start_rpc_server(
        node.clone(),
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            faucet: Some(faucet.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let post = |body: serde_json::Value| async move {
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<Full<bytes::Bytes>>();
        let res = client
            .request(
                http::Request::post(format!("http://{addr}/faucet"))
                    .header("Content-Type", "application/json")
                    .body(Full::new(bytes::Bytes::from(body.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status().as_u16();
        let json: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        (status, json)
    };

    // 1. POST /faucet issue_code:true for FRC20 MUST fail closed when contract has no code on-chain.
    let (st_issue, body_issue) = post(serde_json::json!({
        "asset": "FRC20",
        "owner_tag_hex": "11".repeat(32),
        "issue_code": true,
    }))
    .await;
    assert_eq!(st_issue, 503);
    assert_eq!(body_issue["ok"], false);
    assert_eq!(
        body_issue["error"],
        "tFRC20 contract is not deployed on-chain"
    );

    // 2. Claim submission for FRC20 MUST also fail closed before touching GitHub.
    let (st_claim, body_claim) = post(serde_json::json!({
        "asset": "FRC20",
        "owner_tag_hex": "11".repeat(32),
        "claim_token": "00".repeat(56),
        "gist_url": "https://gist.github.com/test/12345",
    }))
    .await;
    assert_eq!(st_claim, 503);
    assert_eq!(
        body_claim["error"],
        "tFRC20 contract is not deployed on-chain"
    );

    // 3. Shielded FORT issue_code:true still succeeds normally.
    let forts3 = ShieldedWallet::generate()
        .unwrap()
        .payment_address()
        .to_forts3()
        .unwrap();
    let (st_fort, body_fort) = post(serde_json::json!({
        "asset": "FORT_SHIELDED",
        "address": forts3,
        "issue_code": true,
    }))
    .await;
    assert_eq!(st_fort, 200);
    assert!(body_fort["claim_token"].is_string());

    // 4. Once code IS deployed at fir1_addr, info() enables FRC20 and issue_code:true succeeds.
    let code_hash = [0xAB; 32];
    let mut batch = StateWriteBatch::default();
    batch.accounts.insert(
        fir1_addr,
        Account {
            nonce: 0,
            balance: 0,
            code_hash: Some(code_hash),
            storage_root: [0; 32],
        },
    );
    provider.commit_batch(batch).unwrap();

    let info_deployed = faucet.info();
    assert_eq!(info_deployed["frc20_enabled"], true);
    assert_eq!(info_deployed["frc20_drip_amount"], TFRC20_DRIP.to_string());
    assert_eq!(info_deployed["frc20_code_hash"], hex::encode(code_hash));

    let (st_ok, body_ok) = post(serde_json::json!({
        "asset": "FRC20",
        "owner_tag_hex": "11".repeat(32),
        "issue_code": true,
    }))
    .await;
    assert_eq!(st_ok, 200);
    assert!(body_ok["claim_token"].is_string());
}

#[tokio::test]
async fn github_oauth_faucet_info_and_http_rejection_paths() {
    use crate::node::NodeConfig;
    use crate::rpc::{start_rpc_server, RpcQueueConfig};
    use fort_crypto::SigAlg;
    use fort_state::MemoryStateProvider;
    use fort_vm::FortVm;
    use http_body_util::{BodyExt, Full};

    let provider = Arc::new(MemoryStateProvider::new());
    let node = FortNode::new(
        NodeConfig::shared_network_default().unwrap(),
        provider,
        FortVm::with_defaults().unwrap(),
    );
    let faucet = TestnetFaucet::new(
        node.clone(),
        FaucetConfig {
            faucet_key: PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
            fort_drip_amount: MAX_FORT_DRIP,
            fir1_contract: None,
            cooldown: Duration::from_secs(30),
            upstream_sync_peers: vec![],
        },
    )
    .with_github_oauth_for_test(
        std::path::Path::new(":memory:"),
        "Ov23liPublicClientId",
        "super_secret_oauth_value_never_exposed",
        vec![
            "https://fortitude.grexie.com/engineering/faucet/".into(),
            "https://fortitude.grexie.com/quickstart".into(),
        ],
        true,
    )
    .unwrap();

    let info = faucet.info();
    assert_eq!(info["enabled"], true);
    assert_eq!(info["verification"], "github-oauth-v1");
    assert_eq!(info["github_oauth_client_id"], "Ov23liPublicClientId");
    assert_eq!(
        info["github_oauth_authorize_url"],
        "https://github.com/login/oauth/authorize"
    );
    assert_eq!(info["github_device_flow_enabled"], true);
    assert!(!info.to_string().contains("super_secret_oauth_value"));

    let srv = start_rpc_server(
        node,
        "127.0.0.1:0".parse().unwrap(),
        RpcQueueConfig {
            faucet: Some(faucet),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let post = |body: serde_json::Value| async move {
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<Full<bytes::Bytes>>();
        let res = client
            .request(
                http::Request::post(format!("http://{addr}/faucet"))
                    .header("Content-Type", "application/json")
                    .body(Full::new(bytes::Bytes::from(body.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status().as_u16();
        let json: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        (status, json)
    };

    let forts3 = ShieldedWallet::generate()
        .unwrap()
        .payment_address()
        .to_forts3()
        .unwrap();

    // 1. Legacy Gist challenge is rejected cleanly when OAuth is active.
    let (st_gist, body_gist) = post(serde_json::json!({
        "asset": "FORT_SHIELDED",
        "address": forts3,
        "issue_code": true,
    }))
    .await;
    assert_eq!(st_gist, 400);
    assert_eq!(body_gist["ok"], false);
    assert!(body_gist["error"].as_str().unwrap().contains("GitHub login"));

    // 2. Claim with no OAuth proof returns 403 OAuthRequired.
    let (st_no_auth, body_no_auth) = post(serde_json::json!({
        "asset": "FORT_SHIELDED",
        "address": forts3,
    }))
    .await;
    assert_eq!(st_no_auth, 403);
    assert_eq!(
        body_no_auth["error"],
        "Sign in with GitHub to claim from the testnet faucet."
    );

    // 3. Disallowed redirect_uri returns 400 locally without calling GitHub.
    let (st_bad_uri, body_bad_uri) = post(serde_json::json!({
        "asset": "FORT_SHIELDED",
        "address": forts3,
        "github_code": "valid_looking_code_12345",
        "redirect_uri": "https://attacker.example/steal",
    }))
    .await;
    assert_eq!(st_bad_uri, 400);
    assert_eq!(
        body_bad_uri["error"],
        "Unsupported GitHub OAuth redirect URI."
    );
}
