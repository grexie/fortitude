//! Rate-Limited Fortitude v0.1.2 Testnet Faucet (`FORT` + `FIR1` Token Drips).
//!
//! Mounted ONLY on the public rate-limited RPC node when `--enable-faucet` is configured
//! (NEVER on root consensus validators or mainnet!).

use crate::node::FortNode;
use crate::types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness};
use anyhow::{anyhow, bail, Result};
use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, PqKeypair,
    ShieldedPaymentAddress, ShieldedWallet, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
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
            "network": format!("fortitude-testnet-v{}", env!("CARGO_PKG_VERSION")),
            "version": env!("CARGO_PKG_VERSION"),
            "chain_id": self.node.chain_id(),
            "protocol_version": self.node.active_protocol_params(self.node.latest_height() + 1).protocol_version,
            "shielded_only": self.node.active_protocol_params(self.node.latest_height() + 1).shielded_only,
            "shielded_faucet_enabled": true,
            "public_faucet_disabled": true,
            "shielded_verifier": "winterfell-fri-stark-v2",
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
            "FORT_SHIELDED" | "SHIELDED" | "FORT" => {
                // Canonical on-chain Winterfell PQ FRI ZK-STARK shielded faucet drip (`v0.4.0`, `[P0-14]`):
                // Non-anonymous public `fort1...` drips are strictly disabled at Protocol V5+!
                let pay_addr = req.shielded_address.ok_or_else(|| {
                    anyhow!(
                        "non-anonymous public FORT transfers are disabled at protocol v5+ (P0-14); supply shielded_address (forts1...)"
                    )
                })?;
                let target_key = format!("shielded:{}", pay_addr.display_id.to_bech32m());
                self.check_and_record_cooldown(&target_key)?;

                let seed32: [u8; 32] = self
                    .cfg
                    .faucet_key
                    .seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("faucet key must have a 32-byte seed for shielded treasury"))?;
                let faucet_wallet = ShieldedWallet::from_master_seed(&seed32)?;

                let _guard = self.nonce_lock.lock().await;
                let notes = self.node.list_notes(0, 100_000)?;
                let fee: u128 = 5_000_000;
                let needed = self.cfg.fort_drip_amount.saturating_add(fee);

                let mut chosen: Option<(u64, fort_crypto::ShieldedNote, [u8; 32])> = None;
                for rec in notes.iter().rev() {
                    if let Some(note) = faucet_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                        let nf = faucet_wallet.nullifier_for(&note);
                        if note.value >= needed && !self.node.provider().has_nullifier(&nf)? {
                            chosen = Some((rec.leaf_index, note, nf));
                            break;
                        }
                    }
                }
                let (leaf_idx, spend_note, nf0) = chosen.ok_or_else(|| {
                    anyhow!("shielded faucet treasury note currently settling; retry in 1 second")
                })?;

                let merkle_path = self
                    .node
                    .note_merkle_path(leaf_idx)?
                    .ok_or_else(|| anyhow!("missing Merkle path for treasury leaf {leaf_idx}"))?;
                let anchor_root = self.node.state_roots()?.note_root;
                let change = spend_note.value - needed;

                let (out_recip, enc_recip) = EncryptedNote::seal(
                    &pay_addr,
                    self.cfg.fort_drip_amount,
                    NATIVE_FORT_ASSET_ID,
                    b"fortitude-v0.4.0-shielded-faucet",
                )?;
                let (out_change, enc_change) = if change > 0 {
                    EncryptedNote::seal(
                        &faucet_wallet.payment_address(),
                        change,
                        NATIVE_FORT_ASSET_ID,
                        b"faucet-treasury-change",
                    )?
                } else {
                    EncryptedNote::seal_decoy()?
                };

                let (dummy_sw, nf1) = faucet_wallet.dummy_spend()?;
                let val_blinding = random_bytes::<32>()?;
                let val_cm = compute_value_commitment(0, &val_blinding);
                let tag_salt = random_bytes::<32>()?;
                let caller_tag = faucet_wallet.derive_caller_tag(&Address::ZERO, Some(tag_salt));

                let body = TxBody {
                    chain_id: self.node.chain_id(),
                    gas_limit: 200_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Shielded(ShieldedTxBody {
                        anchor_root,
                        nullifiers: vec![nf0, nf1],
                        output_commitments: vec![out_recip.commitment(), out_change.commitment()],
                        encrypted_notes: vec![enc_recip, enc_change],
                        attached_value_commitment: val_cm,
                        disclosed_value: None,
                        fee,
                        caller_tag,
                        target_contract: None,
                        deploy_salt: None,
                        payload: vec![],
                        fee_sponsor: None,
                    }),
                };
                let pub_inputs = body
                    .shielded_public_inputs(self.node.genesis_hash())
                    .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
                let proof = StarkShieldedEngine::prove(
                    &faucet_wallet,
                    &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    &[out_recip, out_change],
                    0,
                    &val_blinding,
                    Some(tag_salt),
                    &pub_inputs,
                )?;
                let env = TxEnvelope {
                    body,
                    witness: TxWitness::Shielded(proof),
                };
                let hash = self.submit_or_relay(env).await?;
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FORT_SHIELDED".into(),
                    amount: self.cfg.fort_drip_amount.to_string(),
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: self.cfg.fir1_contract.map(|a| a.to_bech32m()),
                    message: "Submitted canonical Winterfell PQ FRI STARK shielded FORT drip".into(),
                })
            }
            "FRC20" | "TFRC20" | "FIR1" | "TFIR1" => {
                let contract = self.cfg.fir1_contract.ok_or_else(|| {
                    anyhow!("FRC-20 testnet token contract is not configured on this node")
                })?;
                let hex_str = req.owner_tag_hex.as_ref().ok_or_else(|| {
                    anyhow!(
                        "non-anonymous public FRC-20 drips are disabled at protocol v5+ (P0-14); supply owner_tag_hex (32-byte shielded contract tag)"
                    )
                })?;
                let bytes = hex::decode(hex_str.trim_start_matches("0x"))?;
                let owner_tag: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("owner_tag_hex must be 32 bytes (64 hex chars)"))?;
                self.check_and_record_cooldown(&format!("frc20:{}", hex::encode(owner_tag)))?;

                // Encode FIP-4 4-byte selector for non-standard testnet extension `faucetDrip(tag32)`
                let sel = fort_crypto::fip4_selector("faucetDrip(tag32)");
                let mut payload = Vec::with_capacity(36);
                payload.extend_from_slice(&sel);
                payload.extend_from_slice(&owner_tag);

                let seed32: [u8; 32] = self
                    .cfg
                    .faucet_key
                    .seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("faucet key must have a 32-byte seed for shielded treasury"))?;
                let faucet_wallet = ShieldedWallet::from_master_seed(&seed32)?;

                let _guard = self.nonce_lock.lock().await;
                let notes = self.node.list_notes(0, 100_000)?;
                let fee: u128 = 20_000_000;
                let mut chosen: Option<(u64, fort_crypto::ShieldedNote, [u8; 32])> = None;
                for rec in notes.iter().rev() {
                    if let Some(note) = faucet_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                        let nf = faucet_wallet.nullifier_for(&note);
                        if note.value >= fee && !self.node.provider().has_nullifier(&nf)? {
                            chosen = Some((rec.leaf_index, note, nf));
                            break;
                        }
                    }
                }
                let (leaf_idx, spend_note, nf0) = chosen.ok_or_else(|| {
                    anyhow!("shielded faucet treasury note currently settling; retry in 1 second")
                })?;

                let merkle_path = self
                    .node
                    .note_merkle_path(leaf_idx)?
                    .ok_or_else(|| anyhow!("missing Merkle path for treasury leaf {leaf_idx}"))?;
                let anchor_root = self.node.state_roots()?.note_root;
                let change = spend_note.value - fee;
                let (out_change, enc_change) = if change > 0 {
                    EncryptedNote::seal(
                        &faucet_wallet.payment_address(),
                        change,
                        NATIVE_FORT_ASSET_ID,
                        b"faucet-frc20-change",
                    )?
                } else {
                    EncryptedNote::seal_decoy()?
                };
                let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy()?;
                let (dummy_sw, nf1) = faucet_wallet.dummy_spend()?;
                let val_blinding = random_bytes::<32>()?;
                let val_cm = compute_value_commitment(0, &val_blinding);
                let caller_tag = faucet_wallet.derive_caller_tag(&contract, None);

                let body = TxBody {
                    chain_id: self.node.chain_id(),
                    gas_limit: 1_500_000,
                    gas_price: 100,
                    read_set: vec![],
                    write_set: vec![],
                    kind: TxKind::Shielded(ShieldedTxBody {
                        anchor_root,
                        nullifiers: vec![nf0, nf1],
                        output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                        encrypted_notes: vec![enc_change, enc_decoy],
                        attached_value_commitment: val_cm,
                        disclosed_value: None,
                        fee,
                        caller_tag,
                        target_contract: Some(contract),
                        deploy_salt: None,
                        payload,
                        fee_sponsor: None,
                    }),
                };
                let pub_inputs = body
                    .shielded_public_inputs(self.node.genesis_hash())
                    .ok_or_else(|| anyhow!("missing shielded public inputs"))?;
                let proof = StarkShieldedEngine::prove(
                    &faucet_wallet,
                    &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
                    &[out_change, out_decoy],
                    0,
                    &val_blinding,
                    None,
                    &pub_inputs,
                )?;
                let tx = TxEnvelope {
                    body,
                    witness: TxWitness::Shielded(proof),
                };
                let hash = self.submit_or_relay(tx).await?;
                Ok(FaucetResponse {
                    ok: true,
                    asset: "FRC20".into(),
                    amount: "1000000000000000000000".into(), // 1,000 tFRC20 (18 decimals)
                    tx_hash: Some(hex::encode(hash)),
                    note_leaf_index: None,
                    fir1_contract: Some(contract.to_bech32m()),
                    message: "Submitted anonymous Winterfell STARK FRC-20 faucetDrip transaction".into(),
                })
            }
            other => {
                bail!("unsupported faucet asset '{other}'; supported shielded assets are FORT_SHIELDED and FRC20")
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
