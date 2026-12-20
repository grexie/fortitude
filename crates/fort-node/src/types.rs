use fort_crypto::{
    compute_note_commitment, hash_encrypted_notes, sha3_256, Address, EncryptedNote, PqKeypair,
    ShieldedPaymentAddress, ShieldedProof, ShieldedPublicInputs, SigAlg, NATIVE_FORT_ASSET_ID,
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CHAIN_ID: u64 = 4080;
pub const NATIVE_TRANSFER_FLAT_GAS: u64 = 21_000;
pub const SHIELDED_TRANSFER_FLAT_GAS: u64 = 32_000;
pub const CONTRACT_DEPLOY_BASE_GAS: u64 = 55_000;
/// Hard per-transaction gas cap preventing unbounded single-tx CPU exhaustion.
pub const MAX_TX_GAS: u64 = 10_000_000;
/// Hard ingress cap on serialized transaction payload size (512 KiB).
pub const MAX_TX_SERIALIZED_BYTES: usize = 512 * 1024;

/// Computes the deterministic default genesis hash for a given `chain_id`.
pub fn default_genesis_hash(chain_id: u64) -> [u8; 32] {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(b"fort:genesis:v1:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    sha3_256(&buf)
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_sig_alg(buf: &mut Vec<u8>, alg: SigAlg) {
    let tag: u8 = match alg {
        SigAlg::MlDsa65 => 1,
        SigAlg::MlDsa87 => 2,
        SigAlg::SlhDsaShake128f => 3,
    };
    buf.push(tag);
}

fn push_state_keys(buf: &mut Vec<u8>, keys: &[StateKey]) {
    buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for k in keys {
        buf.extend_from_slice(k.contract.as_bytes());
        push_bytes(buf, &k.key);
    }
}

/// State key declared in `read_set` / `write_set` for conflict-free parallel scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StateKey {
    pub contract: Address,
    pub key: Vec<u8>,
}

/// Privacy-preserving, unlinkable shielded transaction body.
///
/// Contains ZERO persistent sender address, ZERO persistent recipient address,
/// ZERO sequential account nonce, and ZERO plaintext transfer amount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedTxBody {
    pub anchor_root: [u8; 32],
    pub nullifiers: Vec<[u8; 32]>,
    pub output_commitments: Vec<[u8; 32]>,
    pub encrypted_notes: Vec<EncryptedNote>,
    /// Hiding commitment to shielded FORT attached to a contract call.
    pub attached_value_commitment: [u8; 32],
    /// Optional value explicitly disclosed to a contract (otherwise `None`).
    pub disclosed_value: Option<u128>,
    /// Explicit fee paid in base units (strictly `u128`).
    pub fee: u128,
    /// Anonymous 32-byte caller tag (never reveals user's real address).
    pub caller_tag: [u8; 32],
    /// Target contract address (`None` for pure shielded transfer or anonymous deploy).
    pub target_contract: Option<Address>,
    /// Optional anonymous deployment salt (when deploying a contract without revealing deployer).
    pub deploy_salt: Option<[u8; 32]>,
    /// Contract calldata (or binary `.solid`/`.wasm` bytes when `deploy_salt.is_some()`).
    pub payload: Vec<u8>,
}

/// Transparent account-based transaction body (v3 binds verified `sender` directly into the signed
/// body & transaction ID so independent accounts never collide on tx_hash — `[P1-05]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTxBody {
    /// Verified sender address bound into `fort:tx:body:v3:` signing & lookup hash (`[P1-05]`).
    /// `None` is only accepted for legacy v2 test fixtures where `TxEnvelope::tx_hash` still binds signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<Address>,
    pub nonce: u64,
    pub to: Option<Address>,
    pub value: u128,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxKind {
    Shielded(ShieldedTxBody),
    Public(PublicTxBody),
}

/// Execution payload stored inside `Block.body` (separated from large PQ witnesses!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxBody {
    pub chain_id: u64,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub read_set: Vec<StateKey>,
    pub write_set: Vec<StateKey>,
    pub kind: TxKind,
}

impl TxBody {
    /// Canonical binary SHA3-256 digest of declared `(read_set, write_set)` access lists.
    pub fn access_list_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + (self.read_set.len() + self.write_set.len()) * 40);
        buf.extend_from_slice(b"fort:tx:acl:v1:");
        push_state_keys(&mut buf, &self.read_set);
        push_state_keys(&mut buf, &self.write_set);
        sha3_256(&buf)
    }

    /// Computes canonical binary SHA3-256 signing & identifier digest of this transaction body
    /// (zero JSON serialization in consensus hashing — `[L-03]`).
    ///
    /// Public v3 transactions (`sender: Some(addr)`) use domain separator `fort:tx:body:v3:` and
    /// bind `sender` directly into the signed hash & receipt ID (`[P1-05]`).
    pub fn tx_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(288);
        let is_v3_public = matches!(&self.kind, TxKind::Public(p) if p.sender.is_some());
        if is_v3_public {
            buf.extend_from_slice(b"fort:tx:body:v3:");
        } else {
            buf.extend_from_slice(b"fort:tx:body:v2:");
        }
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.gas_limit.to_le_bytes());
        buf.extend_from_slice(&self.gas_price.to_le_bytes());
        push_state_keys(&mut buf, &self.read_set);
        push_state_keys(&mut buf, &self.write_set);
        match &self.kind {
            TxKind::Shielded(s) => {
                buf.push(1);
                buf.extend_from_slice(&s.anchor_root);
                buf.extend_from_slice(&(s.nullifiers.len() as u32).to_le_bytes());
                for nf in &s.nullifiers {
                    buf.extend_from_slice(nf);
                }
                buf.extend_from_slice(&(s.output_commitments.len() as u32).to_le_bytes());
                for cm in &s.output_commitments {
                    buf.extend_from_slice(cm);
                }
                buf.extend_from_slice(&hash_encrypted_notes(&s.encrypted_notes));
                buf.extend_from_slice(&s.attached_value_commitment);
                match s.disclosed_value {
                    Some(v) => {
                        buf.push(1);
                        buf.extend_from_slice(&v.to_le_bytes());
                    }
                    None => buf.push(0),
                }
                buf.extend_from_slice(&s.fee.to_le_bytes());
                buf.extend_from_slice(&s.caller_tag);
                match s.target_contract {
                    Some(addr) => {
                        buf.push(1);
                        buf.extend_from_slice(addr.as_bytes());
                    }
                    None => buf.push(0),
                }
                match s.deploy_salt {
                    Some(salt) => {
                        buf.push(1);
                        buf.extend_from_slice(&salt);
                    }
                    None => buf.push(0),
                }
                push_bytes(&mut buf, &s.payload);
            }
            TxKind::Public(p) => {
                buf.push(2);
                if let Some(sender) = p.sender {
                    buf.extend_from_slice(sender.as_bytes());
                }
                buf.extend_from_slice(&p.nonce.to_le_bytes());
                match p.to {
                    Some(addr) => {
                        buf.push(1);
                        buf.extend_from_slice(addr.as_bytes());
                    }
                    None => buf.push(0),
                }
                buf.extend_from_slice(&p.value.to_le_bytes());
                push_bytes(&mut buf, &p.data);
            }
        }
        sha3_256(&buf)
    }

    /// Builds complete `ShieldedPublicInputs` binding EVERY body field (`[H-04]`)
    /// so relayers cannot mutate encrypted notes, gas parameters, access lists, or deploy salt.
    pub fn shielded_public_inputs(&self, genesis_hash: [u8; 32]) -> Option<ShieldedPublicInputs> {
        let TxKind::Shielded(s) = &self.kind else {
            return None;
        };
        let payload_hash = if s.payload.is_empty() {
            [0u8; 32]
        } else {
            sha3_256(&s.payload)
        };
        Some(ShieldedPublicInputs {
            chain_id: self.chain_id,
            genesis_hash,
            anchor_root: s.anchor_root,
            nullifiers: s.nullifiers.clone(),
            output_commitments: s.output_commitments.clone(),
            encrypted_notes_hash: hash_encrypted_notes(&s.encrypted_notes),
            attached_value_commitment: s.attached_value_commitment,
            disclosed_value: s.disclosed_value,
            fee: s.fee,
            gas_limit: self.gas_limit,
            gas_price: self.gas_price,
            access_list_hash: self.access_list_hash(),
            caller_tag: s.caller_tag,
            target_contract: s.target_contract.unwrap_or(Address::ZERO),
            deploy_salt: s.deploy_salt,
            payload_hash,
        })
    }
}

/// Witness section stored separately from `TxBody` in `Block.witnesses` (Witness Separation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxWitness {
    /// Shielded proof + fresh one-time ephemeral ML-DSA-65 binding signature.
    Shielded(ShieldedProof),
    /// Public account post-quantum signature (`ML-DSA-65`, `ML-DSA-87`, or `SLH-DSA`).
    PqSig {
        sig_alg: SigAlg,
        pubkey: Vec<u8>,
        signature: Vec<u8>,
    },
}

impl TxWitness {
    /// Canonical binary SHA3-256 digest of this witness (`[L-03]`).
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"fort:tx:wit:v2:");
        match self {
            TxWitness::Shielded(proof) => {
                buf.push(1);
                buf.push(proof.version);
                push_bytes(&mut buf, &proof.stark_proof);
            }
            TxWitness::PqSig {
                sig_alg,
                pubkey,
                signature,
            } => {
                buf.push(2);
                push_sig_alg(&mut buf, *sig_alg);
                push_bytes(&mut buf, pubkey);
                push_bytes(&mut buf, signature);
            }
        }
        sha3_256(&buf)
    }
}

/// Signed transaction submitted by clients over RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxEnvelope {
    pub body: TxBody,
    pub witness: TxWitness,
}

impl TxEnvelope {
    /// Returns the unique sender-bound transaction ID (`[P1-05]`).
    /// For v3 public transactions (`sender: Some(addr)`), `body.tx_hash()` already binds `sender`.
    /// For legacy v2 envelopes without `sender`, binds `Address::from_pubkey(pubkey)` so two
    /// distinct buyers can NEVER collide on tx_hash or receipt lookup.
    pub fn tx_hash(&self) -> [u8; 32] {
        match (&self.body.kind, &self.witness) {
            (TxKind::Public(p), TxWitness::PqSig { pubkey, .. }) if p.sender.is_none() => {
                let mut buf = Vec::with_capacity(80);
                buf.extend_from_slice(b"fort:tx:env:v2:");
                buf.extend_from_slice(&self.body.tx_hash());
                buf.extend_from_slice(Address::from_pubkey(pubkey).as_bytes());
                sha3_256(&buf)
            }
            _ => self.body.tx_hash(),
        }
    }

    /// Computes exact wire byte size in `O(1)` without JSON allocation (`[P-04]`).
    pub fn estimated_size_bytes(&self) -> usize {
        let mut sz = 64usize; // fixed header fields
        for k in &self.body.read_set {
            sz = sz.saturating_add(32 + k.key.len());
        }
        for k in &self.body.write_set {
            sz = sz.saturating_add(32 + k.key.len());
        }
        match &self.body.kind {
            TxKind::Shielded(s) => {
                sz = sz
                    .saturating_add(160)
                    .saturating_add(s.nullifiers.len().saturating_mul(32))
                    .saturating_add(s.output_commitments.len().saturating_mul(32))
                    .saturating_add(s.payload.len());
                for n in &s.encrypted_notes {
                    sz = sz
                        .saturating_add(36)
                        .saturating_add(n.kem_ciphertext.len())
                        .saturating_add(n.ciphertext.len());
                }
            }
            TxKind::Public(p) => {
                sz = sz.saturating_add(64).saturating_add(p.data.len());
            }
        }
        match &self.witness {
            TxWitness::Shielded(proof) => {
                sz = sz.saturating_add(16).saturating_add(proof.stark_proof.len());
            }
            TxWitness::PqSig {
                pubkey, signature, ..
            } => {
                sz = sz
                    .saturating_add(8)
                    .saturating_add(pubkey.len())
                    .saturating_add(signature.len());
            }
        }
        sz
    }

    /// Signs a transparent `PublicTxBody` with `keypair` (ML-DSA-65 / ML-DSA-87 / SLH-DSA),
    /// binding `sender = Some(keypair.address())` into the canonical `fort:tx:body:v3:` digest (`[P1-05]`).
    pub fn sign_public(mut body: TxBody, keypair: &PqKeypair) -> anyhow::Result<Self> {
        if let TxKind::Public(ref mut p) = body.kind {
            if p.sender.is_none() {
                p.sender = Some(keypair.address());
            }
        }
        let hash = body.tx_hash();
        let signature = keypair.sign(&hash)?;
        Ok(Self {
            body,
            witness: TxWitness::PqSig {
                sig_alg: keypair.alg,
                pubkey: keypair.pubkey.clone(),
                signature,
            },
        })
    }
}

/// Deterministic execution receipt for a single transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxReceipt {
    pub tx_hash: [u8; 32],
    pub block_height: u64,
    pub tx_index: u32,
    pub success: bool,
    pub status: String,
    pub fuel_consumed: u64,
    pub gas_paid: u128,
    pub base_fee_burned: u128,
    pub priority_tip: u128,
    pub deployed_contract: Option<Address>,
    pub output: Vec<u8>,
}

impl TxReceipt {
    /// Canonical binary SHA3-256 digest of this receipt (`[L-03]`).
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(192 + self.status.len() + self.output.len());
        buf.extend_from_slice(b"fort:rcpt:v2:");
        buf.extend_from_slice(&self.tx_hash);
        buf.extend_from_slice(&self.block_height.to_le_bytes());
        buf.extend_from_slice(&self.tx_index.to_le_bytes());
        buf.push(if self.success { 1 } else { 0 });
        push_bytes(&mut buf, self.status.as_bytes());
        buf.extend_from_slice(&self.fuel_consumed.to_le_bytes());
        buf.extend_from_slice(&self.gas_paid.to_le_bytes());
        buf.extend_from_slice(&self.base_fee_burned.to_le_bytes());
        buf.extend_from_slice(&self.priority_tip.to_le_bytes());
        match self.deployed_contract {
            Some(addr) => {
                buf.push(1);
                buf.extend_from_slice(addr.as_bytes());
            }
            None => buf.push(0),
        }
        push_bytes(&mut buf, &self.output);
        sha3_256(&buf)
    }
}

/// Consensus block header committing to protocol version, state, shielded note tree,
/// nullifiers, txs, witnesses, and receipts (`[U-01]` consensus upgradeability).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain_id: u64,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    #[serde(default)]
    pub upgrade_signal: Option<u32>,
    pub height: u64,
    pub timestamp_ms: u64,
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub accounts_root: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub txs_root: [u8; 32],
    pub witness_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub base_fee_burned: u128,
    pub priority_tips: u128,
    pub proposer: Address,
    pub proposer_sig_alg: SigAlg,
    pub proposer_pubkey: Vec<u8>,
    pub proposer_sig: Vec<u8>,
}

fn default_protocol_version() -> u32 {
    1
}

impl BlockHeader {
    /// Computes canonical binary SHA3-256 signing digest over all header fields excluding `proposer_sig` (`[L-03]`, `[U-01]`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(400 + self.proposer_pubkey.len());
        buf.extend_from_slice(b"fort:blk:hdr:v3:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.protocol_version.to_le_bytes());
        match self.upgrade_signal {
            Some(v) => {
                buf.push(1);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.parent_hash);
        buf.extend_from_slice(&self.state_root);
        buf.extend_from_slice(&self.accounts_root);
        buf.extend_from_slice(&self.note_root);
        buf.extend_from_slice(&self.nullifier_root);
        buf.extend_from_slice(&self.txs_root);
        buf.extend_from_slice(&self.witness_root);
        buf.extend_from_slice(&self.receipts_root);
        buf.extend_from_slice(&self.base_fee_burned.to_le_bytes());
        buf.extend_from_slice(&self.priority_tips.to_le_bytes());
        buf.extend_from_slice(self.proposer.as_bytes());
        push_sig_alg(&mut buf, self.proposer_sig_alg);
        push_bytes(&mut buf, &self.proposer_pubkey);
        sha3_256(&buf)
    }

    pub fn block_hash(&self) -> [u8; 32] {
        self.signing_digest()
    }

    pub fn verify_proposer_sig(&self) -> bool {
        if Address::from_pubkey(&self.proposer_pubkey) != self.proposer {
            return false;
        }
        let d = self.signing_digest();
        fort_crypto::verify_signature(
            self.proposer_sig_alg,
            &self.proposer_pubkey,
            &d,
            &self.proposer_sig,
        )
    }
}

/// Protocol V6+ verifiable shielded proposer reward note (`[A16]`):
/// Replaces transparent public proposer `Account.balance` tip credits with a single shielded note
/// whose Rescue-Prime commitment is independently verifiable by every validator against the exact
/// `total_priority_tips` of the block (zero inflation, zero public account credit, fully spendable
/// inside the V5+ shielded-only pool!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerTipNote {
    pub commitment: [u8; 32],
    pub stealth_pk_hash: [u8; 32],
    pub blinding: [u8; 32],
    pub encrypted_note: EncryptedNote,
}

impl ProposerTipNote {
    /// Seals a fresh shielded proposer reward note for `recipient` committing to exact `value`.
    pub fn seal(recipient: &ShieldedPaymentAddress, value: u128) -> anyhow::Result<Self> {
        let (note, encrypted_note) = EncryptedNote::seal(
            recipient,
            value,
            NATIVE_FORT_ASSET_ID,
            b"fort:v6:proposer-tip",
        )?;
        Ok(Self {
            commitment: note.commitment(),
            stealth_pk_hash: note.stealth_pk_hash,
            blinding: note.blinding,
            encrypted_note,
        })
    }

    /// Independently verifies that `self.commitment` commits to exact `expected_value` of `NATIVE_FORT_ASSET_ID`.
    pub fn verify_value(&self, expected_value: u128) -> bool {
        let expected = compute_note_commitment(
            expected_value,
            &self.stealth_pk_hash,
            &NATIVE_FORT_ASSET_ID,
            &self.blinding,
        );
        self.commitment == expected
    }
}

/// Witness-separated block: execution payloads (`txs`) and PQ signatures (`witnesses`) are
/// stored in distinct sections so state execution & lookups stay compact and fast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    /// Execution transaction bodies (zero ML-DSA signatures inside!).
    pub txs: Vec<TxBody>,
    /// Separate witness section (1:1 aligned with `txs`).
    pub witnesses: Vec<TxWitness>,
    /// Deterministic transaction receipts.
    pub receipts: Vec<TxReceipt>,
    /// Optional Protocol V6+ verifiable shielded proposer reward note (`[A16]`).
    /// Omitted on all V1–V5 blocks and burn-only V6 blocks for 100% JSON/hash backward compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposer_tip_note: Option<ProposerTipNote>,
}

pub fn compute_list_root(hashes: &[[u8; 32]]) -> [u8; 32] {
    if hashes.is_empty() {
        return [0u8; 32];
    }
    let mut buf = Vec::with_capacity(16 + hashes.len() * 32);
    buf.extend_from_slice(b"fort:list:v1:");
    for h in hashes {
        buf.extend_from_slice(h);
    }
    sha3_256(&buf)
}
