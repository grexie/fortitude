use fort_crypto::{
    compute_note_commitment, hash_encrypted_notes_for_protocol, sha3_256, Address, EncryptedNote,
    PqKeypair, ShieldedPaymentAddress, ShieldedProof, ShieldedPublicInputs, SigAlg,
    NATIVE_FORT_ASSET_ID,
};
use serde::{Deserialize, Serialize};

/// Legacy v0.4.x testnet chain ID (retired in v0.5.0 clean break).
pub const LEGACY_TESTNET_4080_CHAIN_ID: u64 = 4080;
/// Fortitude v0.5.0 fresh testnet chain ID (`KoalaBear` + `Poseidon2`, clean genesis).
pub const FINAL_TESTNET_CHAIN_ID: u64 = 4314;
/// Default testnet chain ID for Fortitude v0.5.0 (`4314`).
pub const DEFAULT_CHAIN_ID: u64 = FINAL_TESTNET_CHAIN_ID;
pub const NATIVE_TRANSFER_FLAT_GAS: u64 = 21_000;
pub const SHIELDED_TRANSFER_FLAT_GAS: u64 = 32_000;
pub const CONTRACT_DEPLOY_BASE_GAS: u64 = 55_000;
/// Hard per-transaction gas cap preventing unbounded single-tx CPU exhaustion.
pub const MAX_TX_GAS: u64 = 10_000_000;
/// Hard ingress cap on serialized transaction payload size (512 KiB binary; 512 KiB JSON pre-V9).
pub const MAX_TX_SERIALIZED_BYTES: usize = 512 * 1024;
/// Maximum PoRep `FTSEAL03` batch chunks allowed (`ceil(176 / 4) = 44`, `ZK-004`).
pub const MAX_POREP_BATCH_CHUNKS: usize = 44;
/// Hard ingress cap on dedicated PoRep (`PreCommitSector` / `ProveCommitSector`) serialized payloads (`24 MiB`, `ZK-001` / `ZK-004`).
/// Accommodates full 44-chunk depth-30 `FTSEAL03` binary postcard proofs (all 14 DRG+expander parent proofs per sample) with >50% headroom.
pub const MAX_POREP_TX_SERIALIZED_BYTES: usize = 24 * 1024 * 1024;
/// Hard ingress cap on dedicated PoRep (`PreCommitSector` / `ProveCommitSector`) JSON-RPC payloads (`36 MiB`, `ZK-001` / `ZK-004`).
/// Accommodates full 44-chunk depth-30 `FTSEAL03` hex-encoded JSON transactions (~28-29 MiB) with >20% headroom.
pub const MAX_POREP_TX_JSON_BYTES: usize = 36 * 1024 * 1024;
/// Hard ingress cap on JSON-encoded `TxEnvelope` size once Protocol V9 (`FIP-114` Level 2) is active
/// (2 MiB JSON = matching `rpc.rs::max_body_bytes`, while raw binary size remains capped at 512 KiB).
pub const MAX_TX_JSON_BYTES_V9: usize = 2 * 1024 * 1024;

/// Canonical Genesis Document (`CONSENSUS-006`) committing to chain ID, unique genesis nonce,
/// sorted initial validator set, initial protocol version, vesting timestamp, and allocations root
/// so independent chains or testnets sharing `chain_id` NEVER collide on `genesis_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisDocument {
    pub chain_id: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub genesis_nonce: [u8; 32],
    pub initial_validators: Vec<Address>,
    pub initial_protocol_version: u32,
    pub vesting_genesis_ms: u64,
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub allocations_root: [u8; 32],
}

impl GenesisDocument {
    /// Deterministic canonical SHA3-256 commitment over the full genesis document (`fort:genesis:v2:`).
    pub fn canonical_hash(&self) -> [u8; 32] {
        let mut validators = self.initial_validators.clone();
        validators.sort();
        validators.dedup();
        let mut buf = Vec::with_capacity(128 + validators.len() * 32);
        buf.extend_from_slice(b"fort:genesis:v2:");
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_nonce);
        buf.extend_from_slice(&(validators.len() as u32).to_le_bytes());
        for v in &validators {
            buf.extend_from_slice(v.as_bytes());
        }
        buf.extend_from_slice(&self.initial_protocol_version.to_le_bytes());
        buf.extend_from_slice(&self.vesting_genesis_ms.to_le_bytes());
        buf.extend_from_slice(&self.allocations_root);
        sha3_256(&buf)
    }

    /// Convenience constructor for a chain with explicit validator roster and genesis nonce.
    pub fn new(
        chain_id: u64,
        genesis_nonce: [u8; 32],
        mut initial_validators: Vec<Address>,
        initial_protocol_version: u32,
        vesting_genesis_ms: u64,
        allocations_root: [u8; 32],
    ) -> Self {
        initial_validators.sort();
        initial_validators.dedup();
        Self {
            chain_id,
            genesis_nonce,
            initial_validators,
            initial_protocol_version,
            vesting_genesis_ms,
            allocations_root,
        }
    }
}

/// Computes the deterministic default genesis hash for a given `chain_id` (legacy fallback when
/// no explicit `GenesisDocument` or `genesis_hash` override is supplied).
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
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub key: Vec<u8>,
}

/// Canonical FIP-103 independent fee-sponsor authorization carried natively inside a shielded
/// transaction body (strictly inactive unless `ProtocolParams.allow_fee_sponsorship == true`, `[A15]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSponsorAuth {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub sponsor_id: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub profile: [u8; 32],
    pub sponsor_nonce: u64,
    pub max_sponsored_fee: u128,
    pub expiry_height: u64,
    #[serde(default)]
    pub target_scope: Option<Address>,
    pub sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub sponsor_pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub sponsor_signature: Vec<u8>,
}

impl FeeSponsorAuth {
    /// Derives canonical `sponsor_id = SHA3-256("fort:fip103:sponsor-id:v1:" || sponsor_pubkey)`
    /// (`FIP-103` §2, `MONETARY-008`, matching `fort_crypto::derive_fip103_sponsor_id`).
    pub fn derive_sponsor_id(sponsor_pubkey: &[u8]) -> [u8; 32] {
        let mut buf =
            Vec::with_capacity(fort_crypto::DOMAIN_FIP103_SPONSOR_ID.len() + sponsor_pubkey.len());
        buf.extend_from_slice(fort_crypto::DOMAIN_FIP103_SPONSOR_ID);
        buf.extend_from_slice(sponsor_pubkey);
        sha3_256(&buf)
    }

    /// Legacy pre-v0.8.7 `sponsor_id` derivation retained strictly for verifying pre-existing sponsors.
    fn derive_legacy_sponsor_id(sponsor_pubkey: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(20 + sponsor_pubkey.len());
        buf.extend_from_slice(b"fort:sponsor:id:v1:");
        buf.extend_from_slice(sponsor_pubkey);
        sha3_256(&buf)
    }

    /// Canonical non-circular signing digest matching `FIP-103` §2 byte-for-byte.
    pub fn signing_digest(
        chain_id: u64,
        genesis_hash: [u8; 32],
        profile: &[u8; 32],
        sponsor_id: &[u8; 32],
        sponsor_nonce: u64,
        max_sponsored_fee: u128,
        expiry_height: u64,
        target_scope: Option<Address>,
        unsigned_tx_body_digest: &[u8; 32],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(224);
        buf.extend_from_slice(b"fort:fip103:sponsor:v1:");
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&genesis_hash);
        buf.extend_from_slice(profile);
        buf.extend_from_slice(sponsor_id);
        buf.extend_from_slice(&sponsor_nonce.to_le_bytes());
        buf.extend_from_slice(&max_sponsored_fee.to_le_bytes());
        buf.extend_from_slice(&expiry_height.to_le_bytes());
        match target_scope {
            Some(addr) => {
                buf.push(1);
                buf.extend_from_slice(addr.as_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(unsigned_tx_body_digest);
        sha3_256(&buf)
    }

    /// Independently signs the unsigned shielded transaction body digest with the sponsor's keypair.
    pub fn sign(
        chain_id: u64,
        genesis_hash: [u8; 32],
        profile: [u8; 32],
        sponsor_nonce: u64,
        max_sponsored_fee: u128,
        expiry_height: u64,
        target_scope: Option<Address>,
        unsigned_tx_body_digest: &[u8; 32],
        sponsor_kp: &PqKeypair,
    ) -> anyhow::Result<Self> {
        let sponsor_id = Self::derive_sponsor_id(&sponsor_kp.pubkey);
        let digest = Self::signing_digest(
            chain_id,
            genesis_hash,
            &profile,
            &sponsor_id,
            sponsor_nonce,
            max_sponsored_fee,
            expiry_height,
            target_scope,
            unsigned_tx_body_digest,
        );
        let sponsor_signature = sponsor_kp.sign(&digest)?;
        Ok(Self {
            sponsor_id,
            profile,
            sponsor_nonce,
            max_sponsored_fee,
            expiry_height,
            target_scope,
            sig_alg: sponsor_kp.alg,
            sponsor_pubkey: sponsor_kp.pubkey.clone(),
            sponsor_signature,
        })
    }

    /// Verifies `sponsor_id` binding and canonical PQ signature over `unsigned_tx_body_digest`.
    pub fn verify(
        &self,
        chain_id: u64,
        genesis_hash: [u8; 32],
        unsigned_tx_body_digest: &[u8; 32],
    ) -> bool {
        if self.sig_alg != fort_crypto::SigAlg::MlDsa65 {
            return false;
        }
        if Self::derive_sponsor_id(&self.sponsor_pubkey) != self.sponsor_id
            && Self::derive_legacy_sponsor_id(&self.sponsor_pubkey) != self.sponsor_id
        {
            return false;
        }
        let digest = Self::signing_digest(
            chain_id,
            genesis_hash,
            &self.profile,
            &self.sponsor_id,
            self.sponsor_nonce,
            self.max_sponsored_fee,
            self.expiry_height,
            self.target_scope,
            unsigned_tx_body_digest,
        );
        fort_crypto::verify_signature(
            self.sig_alg,
            &self.sponsor_pubkey,
            &digest,
            &self.sponsor_signature,
        )
    }
}

/// Privacy-preserving, unlinkable shielded transaction body.
///
/// Contains ZERO persistent sender address, ZERO persistent recipient address,
/// ZERO sequential account nonce, and ZERO plaintext transfer amount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedTxBody {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub anchor_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::vec_bytes32")]
    pub nullifiers: Vec<[u8; 32]>,
    #[serde(with = "fort_crypto::hex_serde::vec_bytes32")]
    pub output_commitments: Vec<[u8; 32]>,
    pub encrypted_notes: Vec<EncryptedNote>,
    /// Hiding commitment to shielded FORT attached to a contract call.
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub attached_value_commitment: [u8; 32],
    /// Optional value explicitly disclosed to a contract (otherwise `None`).
    pub disclosed_value: Option<u128>,
    /// Explicit FIP-115 Mode B hidden-amount deposit flag proven in `FortV05KoalaAir` (`[CRIT-2]`).
    #[serde(default)]
    pub has_mode_b_deposit: bool,
    /// Explicit fee paid in base units (strictly `u128`; MUST be `0` when `fee_sponsor.is_some()`).
    pub fee: u128,
    /// Anonymous 32-byte caller tag (never reveals user's real address).
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub caller_tag: [u8; 32],
    /// Target contract address (`None` for pure shielded transfer or anonymous deploy).
    pub target_contract: Option<Address>,
    /// Optional anonymous deployment salt (when deploying a contract without revealing deployer).
    #[serde(with = "fort_crypto::hex_serde::opt_bytes32")]
    pub deploy_salt: Option<[u8; 32]>,
    /// Contract calldata (or binary `.solid`/`.wasm` bytes when `deploy_salt.is_some()`).
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub payload: Vec<u8>,
    /// Optional FIP-103 independent fee-sponsor authorization (`[A15]`).
    /// Never use `skip_serializing_if` here because `SealedBatch` is encoded with positional `postcard`.
    #[serde(default)]
    pub fee_sponsor: Option<FeeSponsorAuth>,
}

/// Transparent account-based transaction body (v3 binds verified `sender` directly into the signed
/// body & transaction ID so independent accounts never collide on tx_hash — `[P1-05]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTxBody {
    /// Verified sender address bound into `fort:tx:body:v3:` signing & lookup hash (`[P1-05]`).
    /// `None` is only accepted for legacy v2 test fixtures where `TxEnvelope::tx_hash` still binds signer.
    #[serde(default)]
    pub sender: Option<Address>,
    pub nonce: u64,
    pub to: Option<Address>,
    pub value: u128,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub data: Vec<u8>,
}

/// Protocol V13 (`v0.8.0`) fee-free system maintenance action signed by a registered
/// ML-DSA-65 validator or storage provider (`TxKind::System`). Strictly rejected on V1–V12.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemTxAction {
    RegisterValidator {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        operator_id: [u8; 32],
        /// Canonical serialized `ShieldedPaymentAddress` bytes for matured shielded epoch rewards.
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        reward_payment_address: Vec<u8>,
    },
    PreCommitSector {
        record: crate::porep::Fip106SectorRecord,
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        claimed_pc_id: [u8; 32],
        openings: Vec<fort_crypto::KoalaStorageSealSampleOpening>,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        proof_bytes: Vec<u8>,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        porep_signature: Vec<u8>,
    },
    ProveCommitSector {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        pc_id: [u8; 32],
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        beacon_1: [u8; 32],
        openings: Vec<fort_crypto::KoalaStorageSealSampleOpening>,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        proof_bytes: Vec<u8>,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        porep_signature: Vec<u8>,
    },
    SubmitPoSt {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        pc_id: [u8; 32],
        epoch: u64,
        cohort: u32,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        response_bytes: Vec<u8>,
    },
    DeclareRecovery {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        pc_id: [u8; 32],
        epoch: u64,
    },
    SubmitRetrievalAudit {
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        receipt_bytes: Vec<u8>,
    },
    SubmitArchiveAppeal {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        segment_id: [u8; 32],
        shard_index: u8,
        challenger: Address,
        reason: String,
    },
    RegisterArchiveSegment {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        segment_id: [u8; 32],
        start_height: u64,
        end_height: u64,
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        manifest_hash: [u8; 32],
        #[serde(with = "fort_crypto::hex_serde::array10_bytes32")]
        shard_roots: [[u8; 32]; 10],
        #[serde(default)]
        compressed_len: u64,
        #[serde(default)]
        shard_len: u64,
        #[serde(default)]
        chunks_per_shard: u32,
        #[serde(default, with = "fort_crypto::hex_serde::bytes32")]
        segment_root: [u8; 32],
    },
    ConfirmShardRepair {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        segment_id: [u8; 32],
        shard_index: u8,
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        provider_id: [u8; 32],
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        shard_root: [u8; 32],
    },
    BeaconCommit {
        epoch: u64,
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        commitment: [u8; 32],
    },
    BeaconReveal {
        epoch: u64,
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        secret: [u8; 32],
    },
    /// `MONETARY-004` / `PRIVACY-002`: Registers a spendable `forts2:` payout address bound to
    /// `prover_payout` (authorized by `sender` whose derived `prover_payout` or provider key matches).
    RegisterProverPayoutAddress {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        prover_payout: [u8; 32],
        forts2_address: String,
    },
    /// `MONETARY-004` / `PRIVACY-002`: Claims user-funded escrowed prover fees into a spendable
    /// shielded note addressed to the registered `forts2:` payout address for `prover_payout`.
    ClaimProverEscrow {
        #[serde(with = "fort_crypto::hex_serde::bytes32")]
        prover_payout: [u8; 32],
    },
}

impl SystemTxAction {
    /// Deterministic canonical binary SHA3-256 digest (zero JSON dependence!).
    pub fn canonical_digest(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"fort:systx:act:v1:");
        let hash_mp = |h: &mut Sha3_256, mp: &fort_crypto::KoalaStorageMerkleProof| {
            h.update(mp.leaf_index.to_le_bytes());
            h.update((mp.siblings.len() as u32).to_le_bytes());
            for sib in &mp.siblings {
                h.update(sib);
            }
        };
        let hash_opening = |h: &mut Sha3_256, o: &fort_crypto::KoalaStorageSealSampleOpening| {
            h.update(o.index.to_le_bytes());
            h.update(o.parent_index.to_le_bytes());
            h.update(o.parent_col_digest);
            h.update(o.data_digest);
            h.update(o.col_leaf);
            h.update(o.replica_leaf);
            hash_mp(h, &o.col_merkle_proof);
            hash_mp(h, &o.replica_merkle_proof);
            hash_mp(h, &o.data_merkle_proof);
            hash_mp(h, &o.parent_merkle_proof);
        };
        match self {
            Self::RegisterValidator {
                operator_id,
                reward_payment_address,
            } => {
                h.update([1u8]);
                h.update(operator_id);
                h.update((reward_payment_address.len() as u32).to_le_bytes());
                h.update(reward_payment_address);
            }
            Self::PreCommitSector {
                record,
                claimed_pc_id,
                openings,
                proof_bytes,
                porep_signature,
            } => {
                // ZK-003: Delegate to canonical `fort_crypto::compute_precommit_sector_digest_v2`
                // so `record.prove_window` is unconditionally bound into the signed system tx digest.
                let mut oh = Sha3_256::new();
                oh.update(b"fort:systx:openings:v2:");
                oh.update((openings.len() as u32).to_le_bytes());
                for o in openings {
                    hash_opening(&mut oh, o);
                }
                let openings_digest: [u8; 32] = oh.finalize().into();
                return fort_crypto::compute_precommit_sector_digest_v2(
                    &fort_crypto::Fip106PreCommitDigestFields {
                        chain_id: record.chain_id,
                        genesis_hash: &record.genesis_hash,
                        profile: &record.profile,
                        provider_pubkey: &record.provider_pubkey,
                        sector_number: record.sector_number,
                        reg_epoch: record.reg_epoch,
                        reg_anchor: &record.reg_anchor,
                        beacon_0: &record.beacon_0,
                        kind: record.kind,
                        assignment_id: &record.assignment_id,
                        comm_d: &record.comm_d,
                        comm_c: &record.comm_c,
                        comm_r: &record.comm_r,
                        replaces_pc_id: &record.replaces_pc_id,
                        precommit_height: record.precommit_height,
                        min_delay: record.min_delay,
                        prove_window: record.prove_window,
                        claimed_pc_id,
                        openings_digest: &openings_digest,
                        proof_bytes,
                        porep_signature,
                    },
                );
            }
            Self::ProveCommitSector {
                pc_id,
                beacon_1,
                openings,
                proof_bytes,
                porep_signature,
            } => {
                h.update([3u8]);
                h.update(pc_id);
                h.update(beacon_1);
                h.update((openings.len() as u32).to_le_bytes());
                for o in openings {
                    hash_opening(&mut h, o);
                }
                h.update((proof_bytes.len() as u32).to_le_bytes());
                h.update(proof_bytes);
                h.update((porep_signature.len() as u32).to_le_bytes());
                h.update(porep_signature);
            }
            Self::SubmitPoSt {
                pc_id,
                epoch,
                cohort,
                response_bytes,
            } => {
                h.update([4u8]);
                h.update(pc_id);
                h.update(epoch.to_le_bytes());
                h.update(cohort.to_le_bytes());
                h.update((response_bytes.len() as u32).to_le_bytes());
                h.update(response_bytes);
            }
            Self::DeclareRecovery { pc_id, epoch } => {
                h.update([5u8]);
                h.update(pc_id);
                h.update(epoch.to_le_bytes());
            }
            Self::SubmitRetrievalAudit { receipt_bytes } => {
                h.update([6u8]);
                h.update((receipt_bytes.len() as u32).to_le_bytes());
                h.update(receipt_bytes);
            }
            Self::SubmitArchiveAppeal {
                segment_id,
                shard_index,
                challenger,
                reason,
            } => {
                h.update([7u8]);
                h.update(segment_id);
                h.update([*shard_index]);
                h.update(challenger.as_bytes());
                h.update((reason.len() as u32).to_le_bytes());
                h.update(reason.as_bytes());
            }
            Self::RegisterArchiveSegment {
                segment_id,
                start_height,
                end_height,
                manifest_hash,
                shard_roots,
                compressed_len,
                shard_len,
                chunks_per_shard,
                segment_root,
            } => {
                h.update([8u8]);
                h.update(segment_id);
                h.update(start_height.to_le_bytes());
                h.update(end_height.to_le_bytes());
                h.update(manifest_hash);
                for sr in shard_roots {
                    h.update(sr);
                }
                if *compressed_len > 0 || *shard_len > 0 || *chunks_per_shard > 0 || *segment_root != [0u8; 32] {
                    h.update(compressed_len.to_le_bytes());
                    h.update(shard_len.to_le_bytes());
                    h.update(chunks_per_shard.to_le_bytes());
                    h.update(segment_root);
                }
            }
            Self::ConfirmShardRepair {
                segment_id,
                shard_index,
                provider_id,
                shard_root,
            } => {
                h.update([9u8]);
                h.update(segment_id);
                h.update([*shard_index]);
                h.update(provider_id);
                h.update(shard_root);
            }
            Self::BeaconCommit { epoch, commitment } => {
                h.update([10u8]);
                h.update(epoch.to_le_bytes());
                h.update(commitment);
            }
            Self::BeaconReveal { epoch, secret } => {
                h.update([11u8]);
                h.update(epoch.to_le_bytes());
                h.update(secret);
            }
            Self::RegisterProverPayoutAddress {
                prover_payout,
                forts2_address,
            } => {
                h.update([12u8]);
                h.update(prover_payout);
                h.update((forts2_address.len() as u32).to_le_bytes());
                h.update(forts2_address.as_bytes());
            }
            Self::ClaimProverEscrow { prover_payout } => {
                h.update([13u8]);
                h.update(prover_payout);
            }
        }
        h.finalize().into()
    }

    /// Exact `O(1)` binary wire byte size estimate (zero heap allocation, zero JSON bloat).
    pub fn is_porep(&self) -> bool {
        matches!(
            self,
            Self::PreCommitSector { .. } | Self::ProveCommitSector { .. }
        )
    }

    pub fn estimated_wire_bytes(&self) -> usize {
        let opening_bytes = |os: &[fort_crypto::KoalaStorageSealSampleOpening]| -> usize {
            os.iter()
                .map(|o| {
                    160usize
                        .saturating_add(o.col_merkle_proof.siblings.len().saturating_mul(32))
                        .saturating_add(o.replica_merkle_proof.siblings.len().saturating_mul(32))
                        .saturating_add(o.data_merkle_proof.siblings.len().saturating_mul(32))
                        .saturating_add(o.parent_merkle_proof.siblings.len().saturating_mul(32))
                })
                .sum()
        };
        match self {
            Self::RegisterValidator {
                reward_payment_address,
                ..
            } => 40usize.saturating_add(reward_payment_address.len()),
            Self::PreCommitSector {
                record,
                openings,
                proof_bytes,
                porep_signature,
                ..
            } => 256usize
                .saturating_add(record.provider_pubkey.len())
                .saturating_add(opening_bytes(openings))
                .saturating_add(proof_bytes.len())
                .saturating_add(porep_signature.len()),
            Self::ProveCommitSector {
                openings,
                proof_bytes,
                porep_signature,
                ..
            } => 96usize
                .saturating_add(opening_bytes(openings))
                .saturating_add(proof_bytes.len())
                .saturating_add(porep_signature.len()),
            Self::SubmitPoSt { response_bytes, .. } => 48usize.saturating_add(response_bytes.len()),
            Self::DeclareRecovery { .. } => 48,
            Self::SubmitRetrievalAudit { receipt_bytes } => {
                16usize.saturating_add(receipt_bytes.len())
            }
            Self::SubmitArchiveAppeal { reason, .. } => 80usize.saturating_add(reason.len()),
            Self::RegisterArchiveSegment { .. } => 416,
            Self::ConfirmShardRepair { .. } => 104,
            Self::BeaconCommit { .. } | Self::BeaconReveal { .. } => 48,
            Self::RegisterProverPayoutAddress { forts2_address, .. } => {
                48usize.saturating_add(forts2_address.len())
            }
            Self::ClaimProverEscrow { .. } => 40,
        }
    }
}

/// Protocol V13 fee-free consensus maintenance transaction body (`gas_price == 0`, zero user FORT fee,
/// rate-limited per `(sender, epoch)` with strictly increasing `seq`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemTxBody {
    pub sender: Address,
    pub epoch: u64,
    pub seq: u64,
    pub action: SystemTxAction,
    /// `CONSENSUS-006`: Optional canonical `genesis_hash` bound into `fort:tx:body:v6:system:`
    /// signing digest (mandatory under Protocol V16+ so system transactions cannot replay across re-genesis!).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub genesis_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxKind {
    Shielded(ShieldedTxBody),
    Public(PublicTxBody),
    System(SystemTxBody),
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

    /// Computes canonical binary SHA3-256 digest of a shielded transaction body **excluding**
    /// `fee_sponsor` so the sponsor can independently sign without circular hashing (`FIP-103` §2, `[A15]`).
    /// Uses canonical v5 framing (`PQ-004`) unconditionally writing `0`/`1` for `has_mode_b_deposit`
    /// (pre-V17 `v1` note hashing; use [`Self::unsigned_sponsored_body_digest_for_protocol`] when
    /// `protocol_version` is known).
    pub fn unsigned_sponsored_body_digest(&self) -> Option<[u8; 32]> {
        let TxKind::Shielded(s) = &self.kind else {
            return None;
        };
        let acl_hash = self.access_list_hash();
        Some(fort_crypto::compute_unsigned_sponsored_body_digest_v5(
            &fort_crypto::ShieldedTxDigestFields {
                chain_id: self.chain_id,
                gas_limit: self.gas_limit,
                gas_price: self.gas_price,
                access_list_hash: &acl_hash,
                anchor_root: &s.anchor_root,
                nullifiers: &s.nullifiers,
                output_commitments: &s.output_commitments,
                encrypted_notes: &s.encrypted_notes,
                attached_value_commitment: &s.attached_value_commitment,
                disclosed_value: s.disclosed_value,
                has_mode_b_deposit: s.has_mode_b_deposit,
                fee: s.fee,
                caller_tag: &s.caller_tag,
                target_contract: s.target_contract,
                deploy_salt: s.deploy_salt.as_ref(),
                payload: &s.payload,
                fee_sponsor: None,
            },
        ))
    }

    /// Protocol-version-aware `unsigned_sponsored_body_digest` (`PQ-004`, `FIP-118`):
    /// uses V17 `hash_encrypted_notes_for_protocol` (binding `kem_alg`) for `protocol_version >= 17`
    /// while preserving pre-V17 `v1` digests for `< 17`.
    pub fn unsigned_sponsored_body_digest_for_protocol(
        &self,
        protocol_version: u32,
    ) -> Option<[u8; 32]> {
        let TxKind::Shielded(s) = &self.kind else {
            return None;
        };
        let acl_hash = self.access_list_hash();
        Some(
            fort_crypto::compute_unsigned_sponsored_body_digest_for_protocol(
                &fort_crypto::ShieldedTxDigestFields {
                    chain_id: self.chain_id,
                    gas_limit: self.gas_limit,
                    gas_price: self.gas_price,
                    access_list_hash: &acl_hash,
                    anchor_root: &s.anchor_root,
                    nullifiers: &s.nullifiers,
                    output_commitments: &s.output_commitments,
                    encrypted_notes: &s.encrypted_notes,
                    attached_value_commitment: &s.attached_value_commitment,
                    disclosed_value: s.disclosed_value,
                    has_mode_b_deposit: s.has_mode_b_deposit,
                    fee: s.fee,
                    caller_tag: &s.caller_tag,
                    target_contract: s.target_contract,
                    deploy_salt: s.deploy_salt.as_ref(),
                    payload: &s.payload,
                    fee_sponsor: None,
                },
                protocol_version,
            ),
        )
    }

    /// Computes canonical binary SHA3-256 signing & identifier digest of this transaction body
    /// (zero JSON serialization in consensus hashing — `[L-03]`, `ZK-006`).
    ///
    /// - Shielded transactions unconditionally use collision-free `v5` framing
    ///   (`fort_crypto::compute_shielded_tx_hash_v5`), binding `has_mode_b_deposit` (`0`/`1`) and
    ///   optional `fee_sponsor` cleanly (`ZK-006`).
    /// - Public v3 transactions (`sender: Some(addr)`) use `fort:tx:body:v3:`.
    /// - System transactions use `fort:tx:body:v5:system:`.
    pub fn tx_hash(&self) -> [u8; 32] {
        if let TxKind::Shielded(s) = &self.kind {
            let acl_hash = self.access_list_hash();
            let sponsor_fields = s.fee_sponsor.as_ref().map(|sp| {
                fort_crypto::FeeSponsorDigestFields {
                    sponsor_id: &sp.sponsor_id,
                    profile: &sp.profile,
                    sponsor_nonce: sp.sponsor_nonce,
                    max_sponsored_fee: sp.max_sponsored_fee,
                    expiry_height: sp.expiry_height,
                    target_scope: sp.target_scope,
                }
            });
            return fort_crypto::compute_shielded_tx_hash_v5(&fort_crypto::ShieldedTxDigestFields {
                chain_id: self.chain_id,
                gas_limit: self.gas_limit,
                gas_price: self.gas_price,
                access_list_hash: &acl_hash,
                anchor_root: &s.anchor_root,
                nullifiers: &s.nullifiers,
                output_commitments: &s.output_commitments,
                encrypted_notes: &s.encrypted_notes,
                attached_value_commitment: &s.attached_value_commitment,
                disclosed_value: s.disclosed_value,
                has_mode_b_deposit: s.has_mode_b_deposit,
                fee: s.fee,
                caller_tag: &s.caller_tag,
                target_contract: s.target_contract,
                deploy_salt: s.deploy_salt.as_ref(),
                payload: &s.payload,
                fee_sponsor: sponsor_fields,
            });
        }
        let mut buf = Vec::with_capacity(320);
        let is_v3_public = matches!(&self.kind, TxKind::Public(p) if p.sender.is_some());
        let is_v6_system = matches!(&self.kind, TxKind::System(s) if s.genesis_hash.is_some());
        let is_v5_system = matches!(&self.kind, TxKind::System(_));
        if is_v6_system {
            buf.extend_from_slice(b"fort:tx:body:v6:system:");
        } else if is_v5_system {
            buf.extend_from_slice(b"fort:tx:body:v5:system:");
        } else if is_v3_public {
            buf.extend_from_slice(b"fort:tx:body:v3:");
        } else {
            buf.extend_from_slice(b"fort:tx:body:v2:");
        }
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        if let TxKind::System(sys) = &self.kind {
            if let Some(gh) = sys.genesis_hash {
                buf.extend_from_slice(&gh);
            }
        }
        buf.extend_from_slice(&self.gas_limit.to_le_bytes());
        buf.extend_from_slice(&self.gas_price.to_le_bytes());
        push_state_keys(&mut buf, &self.read_set);
        push_state_keys(&mut buf, &self.write_set);
        match &self.kind {
            TxKind::Shielded(_) => unreachable!(),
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
            TxKind::System(sys) => {
                buf.push(3);
                buf.extend_from_slice(sys.sender.as_bytes());
                buf.extend_from_slice(&sys.epoch.to_le_bytes());
                buf.extend_from_slice(&sys.seq.to_le_bytes());
                buf.extend_from_slice(&sys.action.canonical_digest());
            }
        }
        sha3_256(&buf)
    }

    /// Builds complete `ShieldedPublicInputs` binding EVERY body field (`[H-04]`)
    /// so relayers cannot mutate encrypted notes, gas parameters, access lists, or deploy salt.
    pub fn shielded_public_inputs(&self, genesis_hash: [u8; 32]) -> Option<ShieldedPublicInputs> {
        self.shielded_public_inputs_for_protocol(genesis_hash, 17)
    }

    pub fn shielded_public_inputs_for_protocol(
        &self,
        genesis_hash: [u8; 32],
        protocol_version: u32,
    ) -> Option<ShieldedPublicInputs> {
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
            encrypted_notes_hash: hash_encrypted_notes_for_protocol(
                &s.encrypted_notes,
                protocol_version,
            ),
            attached_value_commitment: s.attached_value_commitment,
            disclosed_value: s.disclosed_value,
            has_mode_b_deposit: s.has_mode_b_deposit,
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
        #[serde(with = "fort_crypto::hex_serde::bytes")]
        pubkey: Vec<u8>,
        #[serde(with = "fort_crypto::hex_serde::bytes")]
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
    /// Computes the unique sender-bound transaction ID directly from `(body, witness)` without cloning.
    pub fn tx_hash_parts(body: &TxBody, witness: &TxWitness) -> [u8; 32] {
        match (&body.kind, witness) {
            (TxKind::Public(p), TxWitness::PqSig { pubkey, .. }) if p.sender.is_none() => {
                let mut buf = Vec::with_capacity(80);
                buf.extend_from_slice(b"fort:tx:env:v2:");
                buf.extend_from_slice(&body.tx_hash());
                buf.extend_from_slice(Address::from_pubkey(pubkey).as_bytes());
                sha3_256(&buf)
            }
            _ => body.tx_hash(),
        }
    }

    /// Returns the unique sender-bound transaction ID (`[P1-05]`).
    /// For v3 public transactions (`sender: Some(addr)`), `body.tx_hash()` already binds `sender`.
    /// For legacy v2 envelopes without `sender`, binds `Address::from_pubkey(pubkey)` so two
    /// distinct buyers can NEVER collide on tx_hash or receipt lookup.
    pub fn tx_hash(&self) -> [u8; 32] {
        Self::tx_hash_parts(&self.body, &self.witness)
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
                if let Some(ref sp) = s.fee_sponsor {
                    sz = sz
                        .saturating_add(96)
                        .saturating_add(sp.sponsor_pubkey.len())
                        .saturating_add(sp.sponsor_signature.len());
                }
            }
            TxKind::Public(p) => {
                sz = sz.saturating_add(64).saturating_add(p.data.len());
            }
            TxKind::System(sys) => {
                // O(1) exact binary size estimate without JSON inflation (`[AUD-TYPES-01]`):
                // prevents valid ~48 KiB `SubmitPoSt` responses from inflating to >190 KiB JSON!
                sz = sz
                    .saturating_add(64)
                    .saturating_add(sys.action.estimated_wire_bytes());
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

    /// Signs a Protocol V13 fee-free `SystemTxBody` with the validator/provider's ML-DSA-65 keypair.
    pub fn sign_system(mut body: TxBody, keypair: &PqKeypair) -> anyhow::Result<Self> {
        if let TxKind::System(ref mut s) = body.kind {
            s.sender = keypair.address();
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

    /// Signs a genesis-bound Protocol V16+ `SystemTxBody` binding `genesis_hash` into `fort:tx:body:v6:system:` (`CONSENSUS-006`).
    pub fn sign_system_for_genesis(
        mut body: TxBody,
        genesis_hash: [u8; 32],
        keypair: &PqKeypair,
    ) -> anyhow::Result<Self> {
        if let TxKind::System(ref mut s) = body.kind {
            s.sender = keypair.address();
            s.genesis_hash = Some(genesis_hash);
        }
        Self::sign_system(body, keypair)
    }
}

/// Deterministic execution receipt for a single transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxReceipt {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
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
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub output: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "fort_crypto::hex_serde::vec_bytes")]
    pub events: Vec<Vec<u8>>,
}

impl TxReceipt {
    /// Canonical binary SHA3-256 digest of this receipt (`[L-03]`).
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(192 + self.status.len() + self.output.len());
        // Preserve every pre-V7 receipt byte. Only new eventful receipts use v3.
        buf.extend_from_slice(if self.events.is_empty() { b"fort:rcpt:v2:" } else { b"fort:rcpt:v3:" });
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
        if !self.events.is_empty() {
            buf.extend_from_slice(&(self.events.len() as u32).to_le_bytes());
            for event in &self.events { push_bytes(&mut buf, event); }
        }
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
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub parent_hash: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub state_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub accounts_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub note_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub nullifier_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub txs_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub witness_root: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub receipts_root: [u8; 32],
    pub base_fee_burned: u128,
    pub priority_tips: u128,
    pub proposer: Address,
    pub proposer_sig_alg: SigAlg,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub proposer_pubkey: Vec<u8>,
    #[serde(with = "fort_crypto::hex_serde::bytes")]
    pub proposer_sig: Vec<u8>,
    /// BFT consensus round (`0` for first-attempt slot proposals; omitted on V1–V9 wire).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub round: u32,
    /// SHA3-256 hash of the parent height's `QuorumCertificate` (V10+ BFT; `None` on V1–V9).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub parent_qc_hash: Option<[u8; 32]>,
    /// Canonical list root over `Block.equivocation_evidence` IDs (V10+ BFT; `None` on V1–V9).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub evidence_root: Option<[u8; 32]>,
    /// SHA3-256 commitment over the sorted active validator committee at this height (V10+ BFT; `None` on V1–V9).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub committee_root: Option<[u8; 32]>,
    /// Canonical `FIP-104` aggregate `SupplySnapshot` commitment (`SHA3-256("fort:supply:v1:" || ...)`; V11+; `None` on V1–V10).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub supply_root: Option<[u8; 32]>,
    /// Protocol V13 (`v0.8.0`): canonical SHA3-256 commitment to `Block.batch_seal` (`None` on V1–V12 or unsealed blocks).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub batch_seal_root: Option<[u8; 32]>,
    /// Protocol V13 (`v0.8.0`): canonical SHA3-256 commitment to the PQ commit-reveal randomness beacon (`None` on V1–V12).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub beacon_root: Option<[u8; 32]>,
    /// Protocol V13 (`v0.8.0`): canonical SHA3-256 commitment to durable PoRep/PoSt epoch state (`None` on V1–V12).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub storage_root: Option<[u8; 32]>,
    /// Protocol V13 (`v0.8.0`): canonical SHA3-256 commitment to the distributed `6`-of-`10` archive manifest registry (`None` on V1–V12).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub archive_manifest_root: Option<[u8; 32]>,
    /// `CONSENSUS-010`: canonical `genesis_hash` bound into `fort:blk:hdr:v7:` signing preimage
    /// so headers and `DoubleProposal` evidence cannot be replayed across re-genesis chains sharing `chain_id`.
    /// Omitted (`None`) on legacy pre-v0.8.7 blocks so historical replay hashes remain bit-for-bit identical.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "fort_crypto::hex_serde::opt_bytes32")]
    pub genesis_hash: Option<[u8; 32]>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn default_protocol_version() -> u32 {
    1
}

impl BlockHeader {
    /// Builds the canonical domain-separated preimage for `ValidatorSigner` (`PQ-007`) and header hashing.
    ///
    /// - When `self.genesis_hash` is `Some(gh)`, uses `b"fort:blk:hdr:v7:"` (`CONSENSUS-010`) binding `genesis_hash`.
    /// - When `self.genesis_hash` is `None`, preserves exact historical `v3`/`v4`/`v5`/`v6` preimages.
    pub fn signing_preimage(&self) -> Vec<u8> {
        if let Some(ref gh) = self.genesis_hash {
            return fort_crypto::block_header_v7_preimage(&fort_crypto::BlockHeaderV7Fields {
                chain_id: self.chain_id,
                genesis_hash: gh,
                protocol_version: self.protocol_version,
                upgrade_signal: self.upgrade_signal,
                height: self.height,
                timestamp_ms: self.timestamp_ms,
                parent_hash: &self.parent_hash,
                state_root: &self.state_root,
                accounts_root: &self.accounts_root,
                note_root: &self.note_root,
                nullifier_root: &self.nullifier_root,
                txs_root: &self.txs_root,
                witness_root: &self.witness_root,
                receipts_root: &self.receipts_root,
                base_fee_burned: self.base_fee_burned,
                priority_tips: self.priority_tips,
                proposer: self.proposer,
                proposer_sig_alg: self.proposer_sig_alg,
                proposer_pubkey: &self.proposer_pubkey,
                round: self.round,
                parent_qc_hash: self.parent_qc_hash.as_ref(),
                evidence_root: self.evidence_root.as_ref(),
                committee_root: self.committee_root.as_ref(),
                supply_root: self.supply_root.as_ref(),
                batch_seal_root: self.batch_seal_root.as_ref(),
                beacon_root: self.beacon_root.as_ref(),
                storage_root: self.storage_root.as_ref(),
                archive_manifest_root: self.archive_manifest_root.as_ref(),
            });
        }
        let is_v6 = self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V13_080;
        let is_v5 = self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V11_GENESIS_ECON;
        let is_v4 = self.protocol_version >= crate::upgrade::PROTOCOL_VERSION_V10_BFT;
        let mut buf = Vec::with_capacity(700 + self.proposer_pubkey.len());
        if is_v6 {
            buf.extend_from_slice(b"fort:blk:hdr:v6:");
        } else if is_v5 {
            buf.extend_from_slice(b"fort:blk:hdr:v5:");
        } else if is_v4 {
            buf.extend_from_slice(b"fort:blk:hdr:v4:");
        } else {
            buf.extend_from_slice(b"fort:blk:hdr:v3:");
        }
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
        if is_v4 {
            buf.extend_from_slice(&self.round.to_le_bytes());
            match self.parent_qc_hash {
                Some(h) => {
                    buf.push(1);
                    buf.extend_from_slice(&h);
                }
                None => buf.push(0),
            }
            match self.evidence_root {
                Some(h) => {
                    buf.push(1);
                    buf.extend_from_slice(&h);
                }
                None => buf.push(0),
            }
            match self.committee_root {
                Some(h) => {
                    buf.push(1);
                    buf.extend_from_slice(&h);
                }
                None => buf.push(0),
            }
        }
        if is_v5 {
            match self.supply_root {
                Some(h) => {
                    buf.push(1);
                    buf.extend_from_slice(&h);
                }
                None => buf.push(0),
            }
        }
        if is_v6 {
            for opt in [
                self.batch_seal_root,
                self.beacon_root,
                self.storage_root,
                self.archive_manifest_root,
            ] {
                match opt {
                    Some(h) => {
                        buf.push(1);
                        buf.extend_from_slice(&h);
                    }
                    None => buf.push(0),
                }
            }
        }
        buf
    }

    /// Computes canonical binary SHA3-256 signing digest over all header fields excluding `proposer_sig` (`[L-03]`, `[U-01]`, `CONSENSUS-010`).
    pub fn signing_digest(&self) -> [u8; 32] {
        sha3_256(&self.signing_preimage())
    }

    /// Signs this block header through the domain-enforced `ValidatorSigner` abstraction (`PQ-007`).
    pub fn sign_with_signer(
        &mut self,
        signer: &dyn fort_crypto::ValidatorSigner,
    ) -> anyhow::Result<()> {
        self.proposer = signer.address();
        self.proposer_sig_alg = signer.sig_alg();
        self.proposer_pubkey = signer.pubkey().to_vec();
        let preimage = self.signing_preimage();
        self.proposer_sig = signer.sign_block_header_preimage(&preimage)?;
        Ok(())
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
/// whose KoalaBear Poseidon2-16 commitment is independently verifiable by every validator against the exact
/// `total_priority_tips` of the block (zero inflation, zero public account credit, fully spendable
/// inside the V5+ shielded-only pool!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerTipNote {
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub commitment: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
    pub stealth_pk_hash: [u8; 32],
    #[serde(with = "fort_crypto::hex_serde::bytes32")]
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

    /// Independently verifies that `self.commitment` commits to exact `expected_value` of
    /// `NATIVE_FORT_ASSET_ID` AND satisfies `MONETARY-014` KoalaBear field canonicality and
    /// exact `EncryptedNote` wire sizes (preventing storage bloat and non-canonical limb forgery).
    pub fn verify_value(&self, expected_value: u128) -> bool {
        if fort_crypto::validate_proposer_tip_note(
            &self.stealth_pk_hash,
            &self.commitment,
            &self.encrypted_note,
        )
        .is_err()
        {
            return false;
        }
        let expected = compute_note_commitment(
            expected_value,
            &self.stealth_pk_hash,
            &NATIVE_FORT_ASSET_ID,
            &self.blinding,
        );
        self.commitment == expected
    }

    /// Protocol-version-aware `ProposerTipNote` verification (`PQ-006`):
    /// enforces `ML-KEM-768` for `protocol_version < 16` and `ML-KEM-1024` for `protocol_version >= 16`.
    pub fn verify_value_for_protocol(&self, expected_value: u128, protocol_version: u32) -> bool {
        let is_koala = |bytes: &[u8; 32]| {
            bytes
                .chunks_exact(4)
                .all(|c| u32::from_le_bytes(c.try_into().unwrap()) < fort_crypto::KOALABEAR_MODULUS)
        };
        if !is_koala(&self.stealth_pk_hash) || !is_koala(&self.commitment) || self.commitment == [0u8; 32] {
            return false;
        }
        if self
            .encrypted_note
            .validate_canonical_wire_sizes_for_protocol(protocol_version)
            .is_err()
        {
            return false;
        }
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
    /// Optional Protocol V8+ (`v0.5.0`) compact `BLAKE3-256` KoalaBear recursive outer batch seal
    /// produced by a permissionless Proof Network worker (`FIP-100` / `FIP-110`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_seal: Option<fort_crypto::KoalaBatchSeal>,
    /// Optional Protocol V14+ (`v0.8.3`) multiple compact `BLAKE3-256` KoalaBear recursive outer batch seals
    /// (up to 4× `Batch1024` = 4,096 shielded transactions per block). Mutually exclusive with `batch_seal`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_seals: Vec<fort_crypto::KoalaBatchSeal>,
    /// Optional Protocol V10+ (`v0.6.0`) BFT Commit Quorum Certificate finalizing this block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bft_qc: Option<crate::bft::QuorumCertificate>,
    /// Optional Protocol V10+ (`v0.6.0`) cryptographic double-sign / equivocation proofs committed
    /// by `header.evidence_root`, triggering deterministic validator exclusion at `height + 1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub equivocation_evidence: Vec<crate::bft::EquivocationEvidence>,
}

impl Block {
    /// Returns all attached `KoalaBatchSeal`s in canonical order, rejecting non-canonical blocks
    /// that populate both `batch_seal` and `batch_seals` simultaneously.
    pub fn all_batch_seals(&self) -> anyhow::Result<Vec<&fort_crypto::KoalaBatchSeal>> {
        if self.batch_seal.is_some() && !self.batch_seals.is_empty() {
            anyhow::bail!("block cannot populate both batch_seal and batch_seals simultaneously");
        }
        if let Some(ref s) = self.batch_seal {
            Ok(vec![s])
        } else {
            Ok(self.batch_seals.iter().collect())
        }
    }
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
