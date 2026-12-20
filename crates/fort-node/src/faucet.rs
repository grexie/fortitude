//! Rate-Limited Fortitude v0.1.2 Testnet Faucet (`FORT` + `FIR1` Token Drips).
//!
//! Mounted ONLY on the public rate-limited RPC node when `--enable-faucet` is configured
//! (NEVER on root consensus validators or mainnet!).

use crate::node::FortNode;
use crate::types::{PublicTxBody, TxBody, TxEnvelope, TxKind};
use anyhow::{anyhow, bail, Result};
use fort_crypto::{Address, PqKeypair, ShieldedPaymentAddress};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct FaucetConfig {
    pub faucet_key: PqKeypair,
    /// Native `FORT` base units dripped per request (default: `10_000_000_000` = 10B base units).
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
    /// Public `fort1...` address (for `"FORT"` or `"FIR1"` tag derivation).
    pub address: Option<String>,
    /// Optional 32-byte hex `owner_tag` (for `"FIR1"` anonymous token drip).
    pub owner_tag_hex: Option<String>,
    /// Optional `ShieldedPaymentAddress` JSON (for `"FORT_SHIELDED"` unlinkable note drip).
    pub shielded_address: Option<ShieldedPaymentAddress>,
}

fn default_asset() -> String {
    "FORT".to_string()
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
    node: FortNode,
    cooldowns: Arc<Mutex<HashMap<String, Instant>>>,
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

impl TestnetFaucet {
    pub fn new(node: FortNode, cfg: FaucetConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            node,
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
            nonce_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn info(&self) -> serde_json::Value {
        let code_hash_hex = self
            .cfg
            .fir1_contract
            .and_then(|addr| self.node.get_account(&addr).ok())
            .and_then(|acct| acct.code_hash)
            .map(hex::encode);
        serde_json::json!({
            "enabled": true,
            "network": "fortitude-testnet-v0.2.0",
            "chain_id": self.node.chain_id(),
            "faucet_address": self.cfg.faucet_key.address().to_bech32m(),
            "fort_drip_amount": self.cfg.fort_drip_amount.to_string(),
            "frc20_contract": self.cfg.fir1_contract.map(|a| a.to_bech32m()),
            "frc20_code_hash": code_hash_hex,
            "fir1_contract": self.cfg.fir1_contract.map(|a| a.to_bech32m()),
            "cooldown_seconds": self.cfg.cooldown.as_secs(),
        })
    }

    fn check_and_record_cooldown(&self, key: &str) -> Result<()> {
        let mut map = self.cooldowns.lock().unwrap();
        let now = Instant::now();
        if map.len() > 50_000 {
            map.retain(|_, ts| now.duration_since(*ts) < self.cfg.cooldown);
        }
        if let Some(prev) = map.get(key) {
            let elapsed = now.duration_since(*prev);
            if elapsed < self.cfg.cooldown {
                let rem = (self.cfg.cooldown - elapsed).as_secs().max(1);
                bail!("faucet cooldown active; retry in {rem}s");
            }
        }
        map.insert(key.to_string(), now);
        Ok(())
    }

    pub async fn drip(&self, client_ip: &str, req: FaucetRequest) -> Result<FaucetResponse> {
        let asset_upper = req.asset.trim().to_ascii_uppercase();
        self.check_and_record_cooldown(&format!("ip:{client_ip}:{asset_upper}"))?;

        match asset_upper.as_str() {
            "FORT_SHIELDED" | "SHIELDED" => {
                // Followers MUST NEVER mutate local ledger state independently (`[P1-06]`),
                // and shared builds disable mock shielded notes (`[P0-01]`).
                if !self.cfg.upstream_sync_peers.is_empty() || !self.node.allow_devnet_mock_shielded() {
                    bail!(
                        "FORT_SHIELDED faucet is disabled on shared/follower nodes (mock shielded notes are local devnet-only; use asset \"FORT\" or \"FRC20\")"
                    );
                }
                let pay_addr = req
                    .shielded_address
                    .ok_or_else(|| anyhow!("missing shielded_address JSON for FORT_SHIELDED drip"))?;
                let target_key = format!("shielded:{}", pay_addr.display_id.to_bech32m());
                self.check_and_record_cooldown(&target_key)?;

                let (_note, leaf_idx, _roots) = self.node.mint_genesis_shielded_note(
                    &pay_addr,
                    self.cfg.fort_drip_amount,
                    b"fortitude-testnet-v0.1.2-faucet",
                )?;
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FORT_SHIELDED".into(),
                    amount: self.cfg.fort_drip_amount.to_string(),
                    tx_hash: None,
                    note_leaf_index: Some(leaf_idx),
                    fir1_contract: self.cfg.fir1_contract.map(|a| a.to_bech32m()),
                    message: format!(
                        "Minted unlinkable shielded note at leaf #{leaf_idx} on Fortitude v0.1.2 testnet"
                    ),
                })
            }
            "FRC20" | "TFRC20" | "FIR1" | "TFIR1" => {
                let contract = self.cfg.fir1_contract.ok_or_else(|| {
                    anyhow!("FRC-20 testnet token contract is not configured on this node")
                })?;
                let owner_tag: [u8; 32] = if let Some(ref hex_str) = req.owner_tag_hex {
                    let bytes = hex::decode(hex_str.trim_start_matches("0x"))?;
                    bytes
                        .try_into()
                        .map_err(|_| anyhow!("owner_tag_hex must be 32 bytes (64 hex chars)"))?
                } else if let Some(ref addr_s) = req.address {
                    let addr = Address::parse(addr_s)?;
                    fort_crypto::derive_public_caller_tag(&addr, &contract)
                } else {
                    bail!("provide either owner_tag_hex (32-byte anonymous tag) or address (fort1...)");
                };
                self.check_and_record_cooldown(&format!("frc20:{}", hex::encode(owner_tag)))?;

                // Encode FIP-4 4-byte selector for non-standard testnet extension `faucetDrip(tag32)`
                let sel = fort_crypto::fip4_selector("faucetDrip(tag32)");
                let mut payload = Vec::with_capacity(36);
                payload.extend_from_slice(&sel);
                payload.extend_from_slice(&owner_tag);

                let _guard = self.nonce_lock.lock().await;
                let acct = self.node.get_account(&self.cfg.faucet_key.address())?;
                let tx = TxEnvelope::sign_public(
                    TxBody {
                        chain_id: self.node.chain_id(),
                        gas_limit: 1_500_000,
                        gas_price: 100,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Public(PublicTxBody {
                            sender: Some(self.cfg.faucet_key.address()),
                            nonce: acct.nonce,
                            to: Some(contract),
                            value: 0,
                            data: payload,
                        }),
                    },
                    &self.cfg.faucet_key,
                )?;
                let hash = self.submit_or_relay(tx).await?;
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FRC20".into(),
                    amount: "1000000000000000000000".into(), // 1,000 tFRC20 (18 decimals)
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: Some(contract.to_bech32m()),
                    message: "Submitted testnet FRC-20 faucetDrip transaction".into(),
                })
            }
            _ => {
                // Default: native public FORT transfer to `fort1...` address
                let addr_s = req
                    .address
                    .ok_or_else(|| anyhow!("missing fort1... recipient address"))?;
                let dest = Address::parse(&addr_s)?;
                self.check_and_record_cooldown(&format!("fort:{}", dest.to_bech32m()))?;

                let _guard = self.nonce_lock.lock().await;
                let acct = self.node.get_account(&self.cfg.faucet_key.address())?;
                let tx = TxEnvelope::sign_public(
                    TxBody {
                        chain_id: self.node.chain_id(),
                        gas_limit: 100_000,
                        gas_price: 100,
                        read_set: vec![],
                        write_set: vec![],
                        kind: TxKind::Public(PublicTxBody {
                            sender: Some(self.cfg.faucet_key.address()),
                            nonce: acct.nonce,
                            to: Some(dest),
                            value: self.cfg.fort_drip_amount,
                            data: vec![],
                        }),
                    },
                    &self.cfg.faucet_key,
                )?;
                let hash = self.submit_or_relay(tx).await?;
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FORT".into(),
                    amount: self.cfg.fort_drip_amount.to_string(),
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: self.cfg.fir1_contract.map(|a| a.to_bech32m()),
                    message: format!("Submitted native FORT testnet drip to {}", dest.to_bech32m()),
                })
            }
        }
    }

    async fn submit_or_relay(&self, tx: TxEnvelope) -> Result<[u8; 32]> {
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
        self.node.submit_tx(tx)
    }
}
