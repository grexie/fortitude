use fort_crypto::{
    sha3_256, Address, EncryptedNote, PqKeypair, ShieldedProof, ShieldedPublicInputs, SigAlg,
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CHAIN_ID: u64 = 4077;
pub const NATIVE_TRANSFER_FLAT_GAS: u64 = 21_000;
pub const SHIELDED_TRANSFER_FLAT_GAS: u64 = 32_000;
pub const CONTRACT_DEPLOY_BASE_GAS: u64 = 55_000;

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
    /// Contract calldata (or `.solid`/`.wasm`/`.wat` bytes when `deploy_salt.is_some()`).
    pub payload: Vec<u8>,
}

/// Optional transparent account-based transaction body (used for validator/bootstrap/admin flows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTxBody {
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
    /// Computes canonical SHA3-256 signing & identifier digest of this transaction body.
    pub fn tx_hash(&self) -> [u8; 32] {
        let json = serde_json::to_vec(self).expect("TxBody serialization never fails");
        let mut buf = Vec::with_capacity(16 + json.len());
        buf.extend_from_slice(b"fort:tx:body:v1:");
        buf.extend_from_slice(&json);
        sha3_256(&buf)
    }

    pub fn shielded_public_inputs(&self) -> Option<ShieldedPublicInputs> {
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
            anchor_root: s.anchor_root,
            nullifiers: s.nullifiers.clone(),
            output_commitments: s.output_commitments.clone(),
            attached_value_commitment: s.attached_value_commitment,
            disclosed_value: s.disclosed_value,
            fee: s.fee,
            caller_tag: s.caller_tag,
            target_contract: s.target_contract.unwrap_or(Address::ZERO),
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
    pub fn digest(&self) -> [u8; 32] {
        let json = serde_json::to_vec(self).expect("TxWitness serialization never fails");
        let mut buf = Vec::with_capacity(16 + json.len());
        buf.extend_from_slice(b"fort:tx:wit:v1:");
        buf.extend_from_slice(&json);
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
    pub fn tx_hash(&self) -> [u8; 32] {
        self.body.tx_hash()
    }

    /// Signs a transparent `PublicTxBody` with `keypair` (ML-DSA-65 / ML-DSA-87 / SLH-DSA).
    pub fn sign_public(body: TxBody, keypair: &PqKeypair) -> anyhow::Result<Self> {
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

/// Consensus block header committing to state, shielded note tree, nullifiers, txs, witnesses, and receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain_id: u64,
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

impl BlockHeader {
    /// Computes canonical signing digest over all header fields excluding `proposer_sig`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = self.clone();
        h.proposer_sig.clear();
        let bytes = serde_json::to_vec(&h).expect("BlockHeader serialization never fails");
        let mut buf = Vec::with_capacity(16 + bytes.len());
        buf.extend_from_slice(b"fort:blk:hdr:v1:");
        buf.extend_from_slice(&bytes);
        sha3_256(&buf)
    }

    pub fn block_hash(&self) -> [u8; 32] {
        self.signing_digest()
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
