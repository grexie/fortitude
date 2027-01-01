//! Canonical Consensus, Transaction, Sponsor, and `FIP-106` Digest & Verification Helpers (`v0.8.7`).
//!
//! Centralizes cryptographic domain-separated digests and verification primitives shared across
//! `fort-node`, `fort-state`, `fort-vm`, and `fort-cli`, closing:
//! - `ZK-003`: `PreCommitSector` canonical digest v2 binding `prove_window`.
//! - `ZK-004`: Canonical `FIP-106` §3.1 SHA-256 + `GRAPH_SEED` + `fr32` `fip106_replica_id`,
//!   `fip106_reserved_comm_d`, and RC/AC `comm_d` validation.
//! - `ZK-006` & `PQ-004`: Unconditional `0`/`1` `has_mode_b_deposit` framing in `TxBody` v5
//!   (`compute_shielded_tx_hash_v5`) and `unsigned_sponsored_body_digest_v5` (eliminating the
//!   zero-work preimage collision when toggling `has_mode_b_deposit`).
//! - `CONSENSUS-010`: `genesis_hash` binding on `BlockHeader` v7, `BftProposalEnvelope` v2,
//!   `DoubleProposal` v2, and `DoubleEnvelope` v2; `committee_root` + `profile` binding on
//!   `BftVote` v3 (`fort:bft:vote:v3:`).
//! - `MONETARY-008`: `FORT103F` sponsor ID derivation and ML-DSA-65 Proof-of-Possession (`PoP`)
//!   verification preventing unauthenticated `1`-unit front-run cap lockouts.

use crate::address::Address;
use crate::pq::{sha3_256, verify_signature, SigAlg};
use crate::privacy::{hash_encrypted_notes, hash_encrypted_notes_for_protocol, EncryptedNote};
use crate::signer::{
    DOMAIN_BFT_PROPOSAL_V2, DOMAIN_BFT_VOTE_V3, DOMAIN_BLOCK_HEADER_V7,
};
use anyhow::{bail, ensure, Result};
use sha2::{Digest as Sha2Digest, Sha256};

// ---------------------------------------------------------------------------
// ZK-004: Canonical FIP-106 §3.1 SHA-256 + GRAPH_SEED + Fr32 Primitives
// ---------------------------------------------------------------------------

/// Canonical `FIP-106` §2.2 / §3.1 `StackedBucketGraph` seed (`0x08` followed by 31 zero bytes).
pub const FIP106_GRAPH_SEED: [u8; 32] = {
    let mut s = [0u8; 32];
    s[0] = 8;
    s
};

/// Canonical `FIP-106` data Merkle tree depth (`2^30` 32-byte leaves = 32 GiB padded sector).
pub const FIP106_DATA_DEPTH: usize = 30;

/// Truncates the top 2 bits of a 32-byte little-endian SHA-256 digest to a canonical `Fr32` element.
#[inline]
pub fn fip106_fr32(mut hash: [u8; 32]) -> [u8; 32] {
    hash[31] &= 0x3f;
    hash
}

/// Computes the canonical `FIP-106` §3.1 `replica_id` (`SHA-256` + big-endian `sector` +
/// `FIP106_GRAPH_SEED` + `fr32`), matching `rust-fil-proofs` `generate_replica_id` bit-for-bit (`ZK-004`).
pub fn fip106_replica_id(
    provider: &[u8; 32],
    sector_number: u64,
    ticket: &[u8; 32],
    comm_d: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(provider);
    h.update(sector_number.to_be_bytes());
    h.update(ticket);
    h.update(comm_d);
    h.update(FIP106_GRAPH_SEED);
    fip106_fr32(h.finalize().into())
}

#[inline]
fn fip106_sha256_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    fip106_fr32(h.finalize().into())
}

/// Computes the canonical `FIP-106` reserved zero-data commitment `reserved_comm_d()` (depth-30
/// SHA-256 `Fr32` Merkle root of `2^30` zero leaves; `077e5fde...afa63e`) (`ZK-004`).
pub fn fip106_reserved_comm_d() -> [u8; 32] {
    let mut node = [0u8; 32];
    for _ in 0..FIP106_DATA_DEPTH {
        node = fip106_sha256_parent(&node, &node);
    }
    node
}

/// Validates `comm_d` rules for `FIP-106` Reserve Capacity (`kind == 0`, RC) and Archive Capacity
/// (`kind == 1`, AC) sectors (`ZK-004`):
/// - `kind == 0` (RC): MUST have `comm_d == fip106_reserved_comm_d()` and `assignment_id == [0; 32]`.
/// - `kind == 1` (AC): MUST have `comm_d != fip106_reserved_comm_d()`, non-zero `assignment_id`,
///   and `comm_d == expected_assignment_comm_d` (supplied from the authorized archive assignment).
pub fn validate_fip106_sector_comm_d(
    kind: u8,
    assignment_id: &[u8; 32],
    comm_d: &[u8; 32],
    expected_assignment_comm_d: Option<&[u8; 32]>,
) -> Result<()> {
    let reserved = fip106_reserved_comm_d();
    match kind {
        0 => {
            ensure!(
                *comm_d == reserved,
                "ZK-004: RC sector (kind=0) comm_d must equal canonical FIP-106 reserved_comm_d()"
            );
            ensure!(
                *assignment_id == [0u8; 32],
                "ZK-004: RC sector (kind=0) must have all-zero assignment_id"
            );
            Ok(())
        }
        1 => {
            ensure!(
                *assignment_id != [0u8; 32],
                "ZK-004: AC sector (kind=1) must specify a non-zero assignment_id"
            );
            ensure!(
                *comm_d != reserved,
                "ZK-004: AC sector (kind=1) comm_d cannot equal reserved_comm_d()"
            );
            let expected = expected_assignment_comm_d.ok_or_else(|| {
                anyhow::anyhow!(
                    "ZK-004: AC sector (kind=1) requires expected_assignment_comm_d from authorized archive assignment"
                )
            })?;
            ensure!(
                *comm_d == *expected,
                "ZK-004: AC sector (kind=1) comm_d does not match authorized assignment expected_comm_d"
            );
            Ok(())
        }
        other => bail!("invalid FIP-106 sector kind {other} (expected 0=RC or 1=AC)"),
    }
}

// ---------------------------------------------------------------------------
// ZK-003: PreCommitSector Canonical Digest v2 (Binds `prove_window`)
// ---------------------------------------------------------------------------

/// Domain separator for v2 `SystemTxAction::PreCommitSector` canonical digests binding `prove_window` (`ZK-003`).
pub const DOMAIN_SYSTX_PRECOMMIT_V2: &[u8] = b"fort:systx:action:v2:";

/// Borrowed fields of a `PreCommitSector` action for computing its canonical v2 digest (`ZK-003`).
#[derive(Debug, Clone, Copy)]
pub struct Fip106PreCommitDigestFields<'a> {
    pub chain_id: u64,
    pub genesis_hash: &'a [u8; 32],
    pub profile: &'a [u8; 32],
    pub provider_pubkey: &'a [u8],
    pub sector_number: u64,
    pub reg_epoch: u64,
    pub reg_anchor: &'a [u8; 32],
    pub beacon_0: &'a [u8; 32],
    pub kind: u8,
    pub assignment_id: &'a [u8; 32],
    pub comm_d: &'a [u8; 32],
    pub comm_c: &'a [u8; 32],
    pub comm_r: &'a [u8; 32],
    pub replaces_pc_id: &'a [u8; 32],
    pub precommit_height: u64,
    pub min_delay: u64,
    /// Bound unconditionally into v2 digest (`ZK-003`) so relays/proposers cannot mutate it!
    pub prove_window: u64,
    pub claimed_pc_id: &'a [u8; 32],
    pub openings_digest: &'a [u8; 32],
    pub proof_bytes: &'a [u8],
    pub porep_signature: &'a [u8],
}

/// Computes the canonical v2 `PreCommitSector` digest binding `prove_window` (`ZK-003`).
pub fn compute_precommit_sector_digest_v2(fields: &Fip106PreCommitDigestFields<'_>) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        DOMAIN_SYSTX_PRECOMMIT_V2.len()
            + 380
            + fields.provider_pubkey.len()
            + fields.proof_bytes.len()
            + fields.porep_signature.len(),
    );
    buf.extend_from_slice(DOMAIN_SYSTX_PRECOMMIT_V2);
    buf.push(2u8); // PreCommitSector discriminant
    buf.extend_from_slice(&fields.chain_id.to_le_bytes());
    buf.extend_from_slice(fields.genesis_hash);
    buf.extend_from_slice(fields.profile);
    buf.extend_from_slice(&(fields.provider_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(fields.provider_pubkey);
    buf.extend_from_slice(&fields.sector_number.to_le_bytes());
    buf.extend_from_slice(&fields.reg_epoch.to_le_bytes());
    buf.extend_from_slice(fields.reg_anchor);
    buf.extend_from_slice(fields.beacon_0);
    buf.push(fields.kind);
    buf.extend_from_slice(fields.assignment_id);
    buf.extend_from_slice(fields.comm_d);
    buf.extend_from_slice(fields.comm_c);
    buf.extend_from_slice(fields.comm_r);
    buf.extend_from_slice(fields.replaces_pc_id);
    buf.extend_from_slice(&fields.precommit_height.to_le_bytes());
    buf.extend_from_slice(&fields.min_delay.to_le_bytes());
    buf.extend_from_slice(&fields.prove_window.to_le_bytes());
    buf.extend_from_slice(fields.claimed_pc_id);
    buf.extend_from_slice(fields.openings_digest);
    buf.extend_from_slice(&(fields.proof_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(fields.proof_bytes);
    buf.extend_from_slice(&(fields.porep_signature.len() as u32).to_le_bytes());
    buf.extend_from_slice(fields.porep_signature);
    sha3_256(&buf)
}

// ---------------------------------------------------------------------------
// ZK-006 & PQ-004: Collision-Free Shielded TxBody & Sponsored Body Digests (v5)
// ---------------------------------------------------------------------------

/// Domain separator for v5 non-sponsored shielded `TxBody::tx_hash()` binding `has_mode_b_deposit` (`ZK-006`).
pub const DOMAIN_TX_BODY_SHIELDED_V5: &[u8] = b"fort:tx:body:v5:shielded:";
/// Domain separator for v5 sponsored shielded `TxBody::tx_hash()` binding `has_mode_b_deposit` (`ZK-006`).
pub const DOMAIN_TX_BODY_SPONSORED_V5: &[u8] = b"fort:tx:body:v5:sponsored:";
/// Domain separator for v5 `unsigned_sponsored_body_digest()` unconditionally encoding `0`/`1`
/// for `has_mode_b_deposit` (closes the `PQ-004` zero-work preimage collision).
pub const DOMAIN_TX_BODY_SPONSORED_UNSIGNED_V5: &[u8] = b"fort:fip103:sponsor:body:v5:";

/// Borrowed FIP-103 fee sponsor fields (excluding signature) for canonical hashing.
#[derive(Debug, Clone, Copy)]
pub struct FeeSponsorDigestFields<'a> {
    pub sponsor_id: &'a [u8; 32],
    pub profile: &'a [u8; 32],
    pub sponsor_nonce: u64,
    pub max_sponsored_fee: u128,
    pub expiry_height: u64,
    pub target_scope: Option<Address>,
}

/// Borrowed shielded `TxBody` fields for canonical collision-free `v5` hashing (`ZK-006`, `PQ-004`).
#[derive(Debug, Clone, Copy)]
pub struct ShieldedTxDigestFields<'a> {
    pub chain_id: u64,
    pub gas_limit: u64,
    pub gas_price: u128,
    /// Pre-hashed access-list commitment (`SHA3-256` of `(read_set, write_set)`).
    pub access_list_hash: &'a [u8; 32],
    pub anchor_root: &'a [u8; 32],
    pub nullifiers: &'a [[u8; 32]],
    pub output_commitments: &'a [[u8; 32]],
    pub encrypted_notes: &'a [EncryptedNote],
    pub attached_value_commitment: &'a [u8; 32],
    pub disclosed_value: Option<u128>,
    pub has_mode_b_deposit: bool,
    pub fee: u128,
    pub caller_tag: &'a [u8; 32],
    pub target_contract: Option<Address>,
    pub deploy_salt: Option<&'a [u8; 32]>,
    pub payload: &'a [u8],
    pub fee_sponsor: Option<FeeSponsorDigestFields<'a>>,
}

fn push_shielded_common_fields_for_protocol(
    buf: &mut Vec<u8>,
    f: &ShieldedTxDigestFields<'_>,
    protocol_version: Option<u32>,
) {
    buf.extend_from_slice(&f.chain_id.to_le_bytes());
    buf.extend_from_slice(&f.gas_limit.to_le_bytes());
    buf.extend_from_slice(&f.gas_price.to_le_bytes());
    buf.extend_from_slice(f.access_list_hash);
    buf.push(1u8); // TxKind::Shielded discriminant
    buf.extend_from_slice(f.anchor_root);
    buf.extend_from_slice(&(f.nullifiers.len() as u32).to_le_bytes());
    for nf in f.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&(f.output_commitments.len() as u32).to_le_bytes());
    for cm in f.output_commitments {
        buf.extend_from_slice(cm);
    }
    let enc_hash = match protocol_version {
        Some(pv) => hash_encrypted_notes_for_protocol(f.encrypted_notes, pv),
        None => hash_encrypted_notes(f.encrypted_notes),
    };
    buf.extend_from_slice(&enc_hash);
    buf.extend_from_slice(f.attached_value_commitment);
    match f.disclosed_value {
        Some(v) => {
            buf.push(1u8);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        None => buf.push(0u8),
    }
    // Unconditional 1-byte discriminant (`ZK-006`, `PQ-004`): NEVER omit the `0` byte!
    buf.push(u8::from(f.has_mode_b_deposit));
    buf.extend_from_slice(&f.fee.to_le_bytes());
    buf.extend_from_slice(f.caller_tag);
    match f.target_contract {
        Some(addr) => {
            buf.push(1u8);
            buf.extend_from_slice(addr.as_bytes());
        }
        None => buf.push(0u8),
    }
    match f.deploy_salt {
        Some(salt) => {
            buf.push(1u8);
            buf.extend_from_slice(salt);
        }
        None => buf.push(0u8),
    }
    buf.extend_from_slice(&(f.payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(f.payload);
}

fn push_shielded_common_fields(buf: &mut Vec<u8>, f: &ShieldedTxDigestFields<'_>) {
    push_shielded_common_fields_for_protocol(buf, f, None);
}

/// Computes the canonical `v5` shielded `TxBody::tx_hash()` unconditionally committing to
/// `has_mode_b_deposit` (`ZK-006`).
pub fn compute_shielded_tx_hash_v5(fields: &ShieldedTxDigestFields<'_>) -> [u8; 32] {
    let domain = if fields.fee_sponsor.is_some() {
        DOMAIN_TX_BODY_SPONSORED_V5
    } else {
        DOMAIN_TX_BODY_SHIELDED_V5
    };
    let mut buf = Vec::with_capacity(domain.len() + 512 + fields.payload.len());
    buf.extend_from_slice(domain);
    push_shielded_common_fields(&mut buf, fields);
    if let Some(sp) = fields.fee_sponsor {
        buf.extend_from_slice(sp.sponsor_id);
        buf.extend_from_slice(sp.profile);
        buf.extend_from_slice(&sp.sponsor_nonce.to_le_bytes());
        buf.extend_from_slice(&sp.max_sponsored_fee.to_le_bytes());
        buf.extend_from_slice(&sp.expiry_height.to_le_bytes());
        match sp.target_scope {
            Some(addr) => {
                buf.push(1u8);
                buf.extend_from_slice(addr.as_bytes());
            }
            None => buf.push(0u8),
        }
    }
    sha3_256(&buf)
}

/// Computes the collision-free `v5` `unsigned_sponsored_body_digest()` (`PQ-004`), unconditionally
/// writing `0u8` or `1u8` for `has_mode_b_deposit` so toggling the flag can NEVER shift subsequent
/// bytes into a preimage collision! Preserves pre-V17 `v1` note hashing; use
/// [`compute_unsigned_sponsored_body_digest_for_protocol`] when `protocol_version` is known.
pub fn compute_unsigned_sponsored_body_digest_v5(fields: &ShieldedTxDigestFields<'_>) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        DOMAIN_TX_BODY_SPONSORED_UNSIGNED_V5.len() + 400 + fields.payload.len(),
    );
    buf.extend_from_slice(DOMAIN_TX_BODY_SPONSORED_UNSIGNED_V5);
    push_shielded_common_fields(&mut buf, fields);
    sha3_256(&buf)
}

/// Protocol-version-aware `unsigned_sponsored_body_digest()` (`PQ-004`, `FIP-118`):
/// - For `protocol_version < 17`: preserves pre-V17 `v1` `hash_encrypted_notes` bit-for-bit.
/// - For `protocol_version >= 17`: uses `hash_encrypted_notes_for_protocol(..., protocol_version)`
///   (`fort:enc-notes:v2:` / `fort:enc-note:v3:`) unconditionally absorbing `kem_alg` into the
///   sponsor-signed body digest!
pub fn compute_unsigned_sponsored_body_digest_for_protocol(
    fields: &ShieldedTxDigestFields<'_>,
    protocol_version: u32,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        DOMAIN_TX_BODY_SPONSORED_UNSIGNED_V5.len() + 400 + fields.payload.len(),
    );
    buf.extend_from_slice(DOMAIN_TX_BODY_SPONSORED_UNSIGNED_V5);
    push_shielded_common_fields_for_protocol(&mut buf, fields, Some(protocol_version));
    sha3_256(&buf)
}

// ---------------------------------------------------------------------------
// CONSENSUS-010: `genesis_hash` & `committee_root` Binding for Headers, Votes, Proposals, Evidence
// ---------------------------------------------------------------------------

fn sig_alg_code(alg: SigAlg) -> u8 {
    match alg {
        SigAlg::MlDsa65 => 1,
        SigAlg::MlDsa87 => 2,
        SigAlg::SlhDsaShake128f => 3,
    }
}

/// Canonical `BlockHeader` v7 fields binding `genesis_hash` (`CONSENSUS-010`, Protocol V15+).
#[derive(Debug, Clone, Copy)]
pub struct BlockHeaderV7Fields<'a> {
    pub chain_id: u64,
    /// Bound unconditionally into v7 header signing preimage (`CONSENSUS-010`).
    pub genesis_hash: &'a [u8; 32],
    pub protocol_version: u32,
    pub upgrade_signal: Option<u32>,
    pub height: u64,
    pub timestamp_ms: u64,
    pub parent_hash: &'a [u8; 32],
    pub state_root: &'a [u8; 32],
    pub accounts_root: &'a [u8; 32],
    pub note_root: &'a [u8; 32],
    pub nullifier_root: &'a [u8; 32],
    pub txs_root: &'a [u8; 32],
    pub witness_root: &'a [u8; 32],
    pub receipts_root: &'a [u8; 32],
    pub base_fee_burned: u128,
    pub priority_tips: u128,
    pub proposer: Address,
    pub proposer_sig_alg: SigAlg,
    pub proposer_pubkey: &'a [u8],
    pub round: u32,
    pub parent_qc_hash: Option<&'a [u8; 32]>,
    pub evidence_root: Option<&'a [u8; 32]>,
    pub committee_root: Option<&'a [u8; 32]>,
    pub supply_root: Option<&'a [u8; 32]>,
    pub batch_seal_root: Option<&'a [u8; 32]>,
    pub beacon_root: Option<&'a [u8; 32]>,
    pub storage_root: Option<&'a [u8; 32]>,
    pub archive_manifest_root: Option<&'a [u8; 32]>,
}

/// Builds the domain-prefixed `fort:blk:hdr:v7:` signing preimage (pass to
/// `ValidatorSigner::sign_block_header_preimage` or hash with `sha3_256` for verification) (`CONSENSUS-010`).
pub fn block_header_v7_preimage(f: &BlockHeaderV7Fields<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(800 + f.proposer_pubkey.len());
    buf.extend_from_slice(DOMAIN_BLOCK_HEADER_V7);
    buf.extend_from_slice(&f.chain_id.to_le_bytes());
    buf.extend_from_slice(f.genesis_hash);
    buf.extend_from_slice(&f.protocol_version.to_le_bytes());
    match f.upgrade_signal {
        Some(v) => {
            buf.push(1u8);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        None => buf.push(0u8),
    }
    buf.extend_from_slice(&f.height.to_le_bytes());
    buf.extend_from_slice(&f.timestamp_ms.to_le_bytes());
    buf.extend_from_slice(f.parent_hash);
    buf.extend_from_slice(f.state_root);
    buf.extend_from_slice(f.accounts_root);
    buf.extend_from_slice(f.note_root);
    buf.extend_from_slice(f.nullifier_root);
    buf.extend_from_slice(f.txs_root);
    buf.extend_from_slice(f.witness_root);
    buf.extend_from_slice(f.receipts_root);
    buf.extend_from_slice(&f.base_fee_burned.to_le_bytes());
    buf.extend_from_slice(&f.priority_tips.to_le_bytes());
    buf.extend_from_slice(f.proposer.as_bytes());
    buf.push(sig_alg_code(f.proposer_sig_alg));
    buf.extend_from_slice(&(f.proposer_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(f.proposer_pubkey);
    buf.extend_from_slice(&f.round.to_le_bytes());
    for opt in [
        f.parent_qc_hash,
        f.evidence_root,
        f.committee_root,
        f.supply_root,
        f.batch_seal_root,
        f.beacon_root,
        f.storage_root,
        f.archive_manifest_root,
    ] {
        match opt {
            Some(h) => {
                buf.push(1u8);
                buf.extend_from_slice(h);
            }
            None => buf.push(0u8),
        }
    }
    buf
}

/// Computes the canonical `BlockHeader` v7 signing digest binding `genesis_hash` (`CONSENSUS-010`).
pub fn block_header_v7_signing_digest(f: &BlockHeaderV7Fields<'_>) -> [u8; 32] {
    sha3_256(&block_header_v7_preimage(f))
}

/// Canonical `BftVote` v3 fields binding `genesis_hash`, `committee_root`, and `profile` per `FIP-109` (`CONSENSUS-010`).
#[derive(Debug, Clone, Copy)]
pub struct BftVoteV3Fields<'a> {
    pub chain_id: u64,
    pub genesis_hash: &'a [u8; 32],
    pub protocol_version: u32,
    pub committee_root: &'a [u8; 32],
    pub profile: &'a [u8; 32],
    pub height: u64,
    pub round: u32,
    /// `0` = Prepare, `1` = Commit, `2` = Timeout.
    pub vote_type: u8,
    pub block_hash: &'a [u8; 32],
    pub timestamp_ms: u64,
    pub state_root: &'a [u8; 32],
    pub accounts_root: &'a [u8; 32],
    pub note_root: &'a [u8; 32],
    pub nullifier_root: &'a [u8; 32],
    pub manifest_hash: &'a [u8; 32],
    pub high_qc_round: Option<u32>,
}

/// Builds the domain-prefixed `fort:bft:vote:v3:` preimage (`CONSENSUS-010`, `FIP-109`).
pub fn bft_vote_v3_preimage(f: &BftVoteV3Fields<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_BFT_VOTE_V3.len() + 340);
    buf.extend_from_slice(DOMAIN_BFT_VOTE_V3);
    buf.extend_from_slice(&f.chain_id.to_le_bytes());
    buf.extend_from_slice(f.genesis_hash);
    buf.extend_from_slice(&f.protocol_version.to_le_bytes());
    buf.extend_from_slice(f.committee_root);
    buf.extend_from_slice(f.profile);
    buf.extend_from_slice(&f.height.to_le_bytes());
    buf.extend_from_slice(&f.round.to_le_bytes());
    buf.push(f.vote_type);
    buf.extend_from_slice(f.block_hash);
    buf.extend_from_slice(&f.timestamp_ms.to_le_bytes());
    buf.extend_from_slice(f.state_root);
    buf.extend_from_slice(f.accounts_root);
    buf.extend_from_slice(f.note_root);
    buf.extend_from_slice(f.nullifier_root);
    buf.extend_from_slice(f.manifest_hash);
    match f.high_qc_round {
        Some(r) => {
            buf.push(1u8);
            buf.extend_from_slice(&r.to_le_bytes());
        }
        None => buf.push(0u8),
    }
    buf
}

/// Computes the canonical `BftVote` v3 signing digest (`CONSENSUS-010`).
pub fn bft_vote_v3_signing_digest(f: &BftVoteV3Fields<'_>) -> [u8; 32] {
    sha3_256(&bft_vote_v3_preimage(f))
}

/// Canonical `BftProposalEnvelope` v2 fields binding `genesis_hash` and `protocol_version` (`CONSENSUS-010`).
#[derive(Debug, Clone, Copy)]
pub struct BftProposalEnvelopeV2Fields<'a> {
    pub chain_id: u64,
    pub genesis_hash: &'a [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    pub round: u32,
    pub block_hash: &'a [u8; 32],
    pub justify_tc_hash: Option<&'a [u8; 32]>,
    pub proposer: Address,
}

/// Builds the domain-prefixed `fort:bft:prop:v2:` preimage (`CONSENSUS-010`).
pub fn bft_proposal_envelope_v2_preimage(f: &BftProposalEnvelopeV2Fields<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_BFT_PROPOSAL_V2.len() + 180);
    buf.extend_from_slice(DOMAIN_BFT_PROPOSAL_V2);
    buf.extend_from_slice(&f.chain_id.to_le_bytes());
    buf.extend_from_slice(f.genesis_hash);
    buf.extend_from_slice(&f.protocol_version.to_le_bytes());
    buf.extend_from_slice(&f.height.to_le_bytes());
    buf.extend_from_slice(&f.round.to_le_bytes());
    buf.extend_from_slice(f.block_hash);
    match f.justify_tc_hash {
        Some(h) => {
            buf.push(1u8);
            buf.extend_from_slice(h);
        }
        None => buf.push(0u8),
    }
    buf.extend_from_slice(f.proposer.as_bytes());
    buf
}

/// Computes the canonical `BftProposalEnvelope` v2 signing digest (`CONSENSUS-010`).
pub fn bft_proposal_envelope_v2_signing_digest(f: &BftProposalEnvelopeV2Fields<'_>) -> [u8; 32] {
    sha3_256(&bft_proposal_envelope_v2_preimage(f))
}

/// Verifies `DoubleProposal` v2 equivocation evidence strictly bound to `(expected_chain_id,
/// expected_genesis_hash)` (`CONSENSUS-010`), rejecting cross-genesis replay evidence!
#[allow(clippy::too_many_arguments)]
pub fn verify_double_proposal_v2(
    expected_chain_id: u64,
    expected_genesis_hash: &[u8; 32],
    header_a: &BlockHeaderV7Fields<'_>,
    sig_a: &[u8],
    header_b: &BlockHeaderV7Fields<'_>,
    sig_b: &[u8],
) -> Result<()> {
    ensure!(
        header_a.chain_id == expected_chain_id && header_b.chain_id == expected_chain_id,
        "CONSENSUS-010: DoubleProposal chain_id mismatch"
    );
    ensure!(
        header_a.genesis_hash == expected_genesis_hash
            && header_b.genesis_hash == expected_genesis_hash,
        "CONSENSUS-010: DoubleProposal genesis_hash mismatch (cross-genesis replay rejected)"
    );
    ensure!(
        header_a.height == header_b.height && header_a.round == header_b.round,
        "DoubleProposal must share identical (height, round)"
    );
    ensure!(
        header_a.proposer == header_b.proposer
            && header_a.proposer_sig_alg == header_b.proposer_sig_alg
            && header_a.proposer_pubkey == header_b.proposer_pubkey,
        "DoubleProposal must be signed by the same proposer identity"
    );
    ensure!(
        Address::from_pubkey(header_a.proposer_pubkey) == header_a.proposer,
        "DoubleProposal proposer pubkey does not match proposer address"
    );
    let dig_a = block_header_v7_signing_digest(header_a);
    let dig_b = block_header_v7_signing_digest(header_b);
    ensure!(dig_a != dig_b, "DoubleProposal headers are identical");
    ensure!(
        verify_signature(header_a.proposer_sig_alg, header_a.proposer_pubkey, &dig_a, sig_a),
        "DoubleProposal header_a signature invalid"
    );
    ensure!(
        verify_signature(header_b.proposer_sig_alg, header_b.proposer_pubkey, &dig_b, sig_b),
        "DoubleProposal header_b signature invalid"
    );
    Ok(())
}

/// Verifies `DoubleEnvelope` v2 equivocation evidence strictly bound to `(expected_chain_id,
/// expected_genesis_hash)` (`CONSENSUS-010`), rejecting cross-genesis replay evidence!
#[allow(clippy::too_many_arguments)]
pub fn verify_double_envelope_v2(
    expected_chain_id: u64,
    expected_genesis_hash: &[u8; 32],
    proposer_sig_alg: SigAlg,
    proposer_pubkey: &[u8],
    env_a: &BftProposalEnvelopeV2Fields<'_>,
    sig_a: &[u8],
    env_b: &BftProposalEnvelopeV2Fields<'_>,
    sig_b: &[u8],
) -> Result<()> {
    ensure!(
        env_a.chain_id == expected_chain_id && env_b.chain_id == expected_chain_id,
        "CONSENSUS-010: DoubleEnvelope chain_id mismatch"
    );
    ensure!(
        env_a.genesis_hash == expected_genesis_hash && env_b.genesis_hash == expected_genesis_hash,
        "CONSENSUS-010: DoubleEnvelope genesis_hash mismatch (cross-genesis replay rejected)"
    );
    ensure!(
        env_a.height == env_b.height && env_a.round == env_b.round,
        "DoubleEnvelope must share identical (height, round)"
    );
    ensure!(
        env_a.proposer == env_b.proposer
            && Address::from_pubkey(proposer_pubkey) == env_a.proposer,
        "DoubleEnvelope proposer mismatch"
    );
    ensure!(
        env_a.block_hash != env_b.block_hash,
        "DoubleEnvelope envelopes must target distinct block hashes"
    );
    let dig_a = bft_proposal_envelope_v2_signing_digest(env_a);
    let dig_b = bft_proposal_envelope_v2_signing_digest(env_b);
    ensure!(
        verify_signature(proposer_sig_alg, proposer_pubkey, &dig_a, sig_a),
        "DoubleEnvelope env_a signature invalid"
    );
    ensure!(
        verify_signature(proposer_sig_alg, proposer_pubkey, &dig_b, sig_b),
        "DoubleEnvelope env_b signature invalid"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// MONETARY-008: `FORT103F` Sponsor ID Derivation & ML-DSA-65 Proof-of-Possession
// ---------------------------------------------------------------------------

/// Domain separator for canonical `FIP-103` sponsor ID derivation from ML-DSA-65 pubkey (`MONETARY-008`).
pub const DOMAIN_FIP103_SPONSOR_ID: &[u8] = b"fort:fip103:sponsor-id:v1:";
/// Domain separator for `FORT103F` budget initialization / cap-update Proof-of-Possession (`MONETARY-008`).
pub const DOMAIN_FIP103_SPONSOR_ADMIN_POP: &[u8] = b"fort:fip103:sponsor-admin:pop:v1:";

/// Canonical ML-DSA-65 verifying key size in bytes (NIST FIPS 204).
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;

/// Derives the canonical 32-byte `FIP-103` `sponsor_id` from a raw 1,952-byte ML-DSA-65 pubkey (`MONETARY-008`).
pub fn derive_fip103_sponsor_id(sponsor_pubkey: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        sponsor_pubkey.len() == ML_DSA_65_PUBKEY_LEN,
        "MONETARY-008: FIP-103 sponsor pubkey must be {ML_DSA_65_PUBKEY_LEN} bytes (ML-DSA-65), got {}",
        sponsor_pubkey.len()
    );
    let mut buf = Vec::with_capacity(DOMAIN_FIP103_SPONSOR_ID.len() + sponsor_pubkey.len());
    buf.extend_from_slice(DOMAIN_FIP103_SPONSOR_ID);
    buf.extend_from_slice(sponsor_pubkey);
    Ok(sha3_256(&buf))
}

/// Computes the canonical `FORT103F` Proof-of-Possession digest signed by the sponsor's ML-DSA-65
/// key to authorize initial budget creation or cap updates (`MONETARY-008`).
#[allow(clippy::too_many_arguments)]
pub fn compute_fip103_sponsor_pop_digest(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    sponsor_id: &[u8; 32],
    admin_caller_tag: &[u8; 32],
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    allowed_target: Option<Address>,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_FIP103_SPONSOR_ADMIN_POP.len() + 180);
    buf.extend_from_slice(DOMAIN_FIP103_SPONSOR_ADMIN_POP);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(sponsor_id);
    buf.extend_from_slice(admin_caller_tag);
    buf.extend_from_slice(&max_fee_per_tx.to_le_bytes());
    buf.extend_from_slice(&max_spend_per_epoch.to_le_bytes());
    match allowed_target {
        Some(addr) => {
            buf.push(1u8);
            buf.extend_from_slice(addr.as_bytes());
        }
        None => buf.push(0u8),
    }
    sha3_256(&buf)
}

/// Verifies a `FORT103F` ML-DSA-65 Proof-of-Possession authorizing sponsor budget initialization or
/// cap updates (`MONETARY-008`), preventing an unauthenticated front-runner from locking a
/// `sponsor_id` with `max_fee_per_tx = 1`!
#[allow(clippy::too_many_arguments)]
pub fn verify_fip103_sponsor_pop(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    sponsor_id: &[u8; 32],
    sponsor_pubkey: &[u8],
    admin_caller_tag: &[u8; 32],
    max_fee_per_tx: u128,
    max_spend_per_epoch: u128,
    allowed_target: Option<Address>,
    pop_signature: &[u8],
) -> Result<()> {
    let derived = derive_fip103_sponsor_id(sponsor_pubkey)?;
    ensure!(
        derived == *sponsor_id,
        "MONETARY-008: sponsor_pubkey does not derive claimed sponsor_id"
    );
    ensure!(
        *admin_caller_tag != [0u8; 32],
        "MONETARY-008: admin_caller_tag cannot be all-zero"
    );
    let digest = compute_fip103_sponsor_pop_digest(
        chain_id,
        genesis_hash,
        sponsor_id,
        admin_caller_tag,
        max_fee_per_tx,
        max_spend_per_epoch,
        allowed_target,
    );
    ensure!(
        verify_signature(SigAlg::MlDsa65, sponsor_pubkey, &digest, pop_signature),
        "MONETARY-008: invalid ML-DSA-65 Proof-of-Possession signature on FORT103F sponsor budget"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::PqKeypair;

    #[test]
    fn zk004_fip106_replica_id_and_reserved_comm_d_match_reference_golden_vectors() {
        // Exact golden vectors from `crates/fort-node/src/reference_data.rs` / `rust-fil-proofs`!
        assert_eq!(
            hex::encode(fip106_replica_id(&[1; 32], 42, &[2; 32], &[3; 32])),
            "f050b35daef7ee40858ab23c9524b8336e2e378fb5bc867f02d07bc59f5fc43a"
        );
        let reserved = fip106_reserved_comm_d();
        assert_eq!(
            hex::encode(reserved),
            "077e5fde35c50a9303a55009e3498a4ebedff39c42b710b730d8ec7ac7afa63e"
        );

        // RC (kind=0) requires reserved_comm_d() and zero assignment_id.
        validate_fip106_sector_comm_d(0, &[0u8; 32], &reserved, None).unwrap();
        assert!(validate_fip106_sector_comm_d(0, &[0u8; 32], &[0x11; 32], None).is_err());
        assert!(validate_fip106_sector_comm_d(0, &[1u8; 32], &reserved, None).is_err());

        // AC (kind=1) rejects reserved_comm_d(), zero assignment_id, missing/mismatched expected_comm_d.
        let expected_ac = [0x22u8; 32];
        validate_fip106_sector_comm_d(1, &[0xAA; 32], &expected_ac, Some(&expected_ac)).unwrap();
        assert!(validate_fip106_sector_comm_d(1, &[0xAA; 32], &reserved, Some(&reserved)).is_err());
        assert!(validate_fip106_sector_comm_d(1, &[0xAA; 32], &expected_ac, None).is_err());
        assert!(
            validate_fip106_sector_comm_d(1, &[0xAA; 32], &[0x33; 32], Some(&expected_ac)).is_err()
        );
        assert!(
            validate_fip106_sector_comm_d(1, &[0u8; 32], &expected_ac, Some(&expected_ac)).is_err()
        );
    }

    #[test]
    fn zk003_precommit_digest_v2_binds_prove_window() {
        let base = Fip106PreCommitDigestFields {
            chain_id: 4314,
            genesis_hash: &[0x11; 32],
            profile: &[0x22; 32],
            provider_pubkey: &[0x33; 32],
            sector_number: 7,
            reg_epoch: 12,
            reg_anchor: &[0x44; 32],
            beacon_0: &[0x55; 32],
            kind: 0,
            assignment_id: &[0; 32],
            comm_d: &fip106_reserved_comm_d(),
            comm_c: &[0x66; 32],
            comm_r: &[0x77; 32],
            replaces_pc_id: &[0; 32],
            precommit_height: 1000,
            min_delay: 50,
            prove_window: 200,
            claimed_pc_id: &[0x88; 32],
            openings_digest: &[0x99; 32],
            proof_bytes: b"proof",
            porep_signature: b"sig",
        };
        let mut mutated = base;
        mutated.prove_window = 201;
        assert_ne!(
            compute_precommit_sector_digest_v2(&base),
            compute_precommit_sector_digest_v2(&mutated),
            "ZK-003: PreCommitSector digest v2 must bind prove_window"
        );
    }

    #[test]
    fn zk006_and_pq004_unconditional_mode_b_discriminant_prevents_collisions() {
        // Construct the exact PQ-004 colliding pair `(Tx A, Tx B)` where omitting the `0` byte
        // for `has_mode_b_deposit = false` shifted `fee = 1` (LE: 01 00 ... 00) into `has_mode_b_deposit = true, fee = 0`!
        let caller_a = [0xAAu8; 32];
        let mut caller_b = [0xAAu8; 32];
        caller_b[31] = 0x00;

        let tx_a = ShieldedTxDigestFields {
            chain_id: 4314,
            gas_limit: 500_000,
            gas_price: 100,
            access_list_hash: &[0x11; 32],
            anchor_root: &[0x22; 32],
            nullifiers: &[[0x33; 32], [0x44; 32]],
            output_commitments: &[[0x55; 32], [0x66; 32]],
            encrypted_notes: &[],
            attached_value_commitment: &[0x77; 32],
            disclosed_value: None,
            has_mode_b_deposit: true,
            fee: 0,
            caller_tag: &caller_a,
            target_contract: Some(Address([0x88; 32])),
            deploy_salt: None,
            payload: b"transfer",
            fee_sponsor: None,
        };
        let mut tx_b = tx_a;
        tx_b.has_mode_b_deposit = false;
        tx_b.fee = 1; // LE starts with 0x01, colliding with `push(1)` if `false` writes 0 bytes!
        tx_b.caller_tag = &caller_b;

        assert_ne!(
            compute_unsigned_sponsored_body_digest_v5(&tx_a),
            compute_unsigned_sponsored_body_digest_v5(&tx_b),
            "PQ-004: unsigned_sponsored_body_digest_v5 must reject shifted preimage collision"
        );

        // ZK-006: two bodies differing solely in `has_mode_b_deposit` MUST have distinct tx_hash!
        let mut tx_flip = tx_a;
        tx_flip.has_mode_b_deposit = false;
        assert_ne!(
            compute_shielded_tx_hash_v5(&tx_a),
            compute_shielded_tx_hash_v5(&tx_flip),
            "ZK-006: shielded tx_hash v5 must commit to has_mode_b_deposit"
        );
    }

    #[test]
    fn consensus010_genesis_hash_and_committee_root_prevent_cross_genesis_equivocation_replay() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let gen_a = [0x11u8; 32];
        let gen_b = [0x22u8; 32];

        let hdr_a = BlockHeaderV7Fields {
            chain_id: 4314,
            genesis_hash: &gen_a,
            protocol_version: 15,
            upgrade_signal: None,
            height: 50,
            timestamp_ms: 1_700_000_000_000,
            parent_hash: &[0x01; 32],
            state_root: &[0x02; 32],
            accounts_root: &[0x03; 32],
            note_root: &[0x04; 32],
            nullifier_root: &[0x05; 32],
            txs_root: &[0x06; 32],
            witness_root: &[0x07; 32],
            receipts_root: &[0x08; 32],
            base_fee_burned: 100,
            priority_tips: 10,
            proposer: kp.address(),
            proposer_sig_alg: kp.alg,
            proposer_pubkey: &kp.pubkey,
            round: 0,
            parent_qc_hash: Some(&[0x09; 32]),
            evidence_root: None,
            committee_root: Some(&[0x0A; 32]),
            supply_root: Some(&[0x0B; 32]),
            batch_seal_root: None,
            beacon_root: None,
            storage_root: None,
            archive_manifest_root: None,
        };
        let mut hdr_a2 = hdr_a;
        hdr_a2.state_root = &[0xFF; 32];
        let mut hdr_old_gen = hdr_a;
        hdr_old_gen.genesis_hash = &gen_b;
        hdr_old_gen.state_root = &[0xEE; 32];

        let sig_a = kp.sign(&block_header_v7_signing_digest(&hdr_a)).unwrap();
        let sig_a2 = kp.sign(&block_header_v7_signing_digest(&hdr_a2)).unwrap();
        let sig_old = kp
            .sign(&block_header_v7_signing_digest(&hdr_old_gen))
            .unwrap();

        // Same-genesis double proposal verifies cleanly.
        verify_double_proposal_v2(4314, &gen_a, &hdr_a, &sig_a, &hdr_a2, &sig_a2).unwrap();
        // Cross-genesis replay MUST fail even with identical chain_id = 4314!
        assert!(
            verify_double_proposal_v2(4314, &gen_a, &hdr_a, &sig_a, &hdr_old_gen, &sig_old)
                .is_err()
        );
        // Transplanting `sig_old` onto `hdr_a` with `gen_a` fails signature check too!
        let mut hdr_transplanted = hdr_old_gen;
        hdr_transplanted.genesis_hash = &gen_a;
        assert!(
            verify_double_proposal_v2(4314, &gen_a, &hdr_a, &sig_a, &hdr_transplanted, &sig_old)
                .is_err()
        );

        // DoubleEnvelope v2 rejects cross-genesis replay.
        let env_a = BftProposalEnvelopeV2Fields {
            chain_id: 4314,
            genesis_hash: &gen_a,
            protocol_version: 15,
            height: 50,
            round: 0,
            block_hash: &[0xAA; 32],
            justify_tc_hash: None,
            proposer: kp.address(),
        };
        let mut env_b = env_a;
        env_b.block_hash = &[0xBB; 32];
        let mut env_old = env_b;
        env_old.genesis_hash = &gen_b;
        let esig_a = kp.sign(&bft_proposal_envelope_v2_signing_digest(&env_a)).unwrap();
        let esig_b = kp.sign(&bft_proposal_envelope_v2_signing_digest(&env_b)).unwrap();
        let esig_old = kp
            .sign(&bft_proposal_envelope_v2_signing_digest(&env_old))
            .unwrap();
        verify_double_envelope_v2(4314, &gen_a, kp.alg, &kp.pubkey, &env_a, &esig_a, &env_b, &esig_b)
            .unwrap();
        assert!(verify_double_envelope_v2(
            4314,
            &gen_a,
            kp.alg,
            &kp.pubkey,
            &env_a,
            &esig_a,
            &env_old,
            &esig_old
        )
        .is_err());

        // BftVote v3 binds committee_root and profile.
        let vote_a = BftVoteV3Fields {
            chain_id: 4314,
            genesis_hash: &gen_a,
            protocol_version: 15,
            committee_root: &[0x10; 32],
            profile: &[0x20; 32],
            height: 50,
            round: 1,
            vote_type: 1,
            block_hash: &[0xAA; 32],
            timestamp_ms: 1_700_000_000_000,
            state_root: &[0x02; 32],
            accounts_root: &[0x03; 32],
            note_root: &[0x04; 32],
            nullifier_root: &[0x05; 32],
            manifest_hash: &[0x06; 32],
            high_qc_round: Some(0),
        };
        let mut vote_diff_comm = vote_a;
        vote_diff_comm.committee_root = &[0x11; 32];
        let mut vote_diff_prof = vote_a;
        vote_diff_prof.profile = &[0x21; 32];
        assert_ne!(
            bft_vote_v3_signing_digest(&vote_a),
            bft_vote_v3_signing_digest(&vote_diff_comm)
        );
        assert_ne!(
            bft_vote_v3_signing_digest(&vote_a),
            bft_vote_v3_signing_digest(&vote_diff_prof)
        );
    }

    #[test]
    fn monetary008_fip103_sponsor_pop_blocks_unauthorized_front_run_lockout() {
        let legit_sponsor = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let attacker = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let sponsor_id = derive_fip103_sponsor_id(&legit_sponsor.pubkey).unwrap();
        let genesis = [0x42u8; 32];
        let admin_tag = [0x77u8; 32];

        // Legitimate sponsor signs PoP for its intended caps.
        let dig = compute_fip103_sponsor_pop_digest(
            4314,
            &genesis,
            &sponsor_id,
            &admin_tag,
            1_000_000_000_000,
            100_000_000_000_000,
            None,
        );
        let legit_sig = legit_sponsor.sign(&dig).unwrap();
        verify_fip103_sponsor_pop(
            4314,
            &genesis,
            &sponsor_id,
            &legit_sponsor.pubkey,
            &admin_tag,
            1_000_000_000_000,
            100_000_000_000_000,
            None,
            &legit_sig,
        )
        .unwrap();

        // Front-running attacker trying to lock caps at `max_fee_per_tx = 1` MUST fail!
        let attack_dig = compute_fip103_sponsor_pop_digest(
            4314,
            &genesis,
            &sponsor_id,
            &[0x99; 32],
            1,
            1,
            None,
        );
        let attack_sig = attacker.sign(&attack_dig).unwrap();
        assert!(verify_fip103_sponsor_pop(
            4314,
            &genesis,
            &sponsor_id,
            &attacker.pubkey,
            &[0x99; 32],
            1,
            1,
            None,
            &attack_sig,
        )
        .is_err());
        // Replaying legit PoP with mutated cap or different chain/genesis MUST fail!
        assert!(verify_fip103_sponsor_pop(
            4314,
            &genesis,
            &sponsor_id,
            &legit_sponsor.pubkey,
            &admin_tag,
            1,
            1,
            None,
            &legit_sig,
        )
        .is_err());
        assert!(verify_fip103_sponsor_pop(
            4134,
            &genesis,
            &sponsor_id,
            &legit_sponsor.pubkey,
            &admin_tag,
            1_000_000_000_000,
            100_000_000_000_000,
            None,
            &legit_sig,
        )
        .is_err());
    }
}
