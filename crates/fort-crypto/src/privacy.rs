//! Post-Quantum Privacy & Unlinkable Shielded Transactions for Fortitude (FORT) v0.5.1.
//!
//! Design guarantees (cryptographically enforced by `fort-zk` Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK):
//! 1. **Private Balances & Amounts:** Funds live in shielded Poseidon2-16 note commitments over
//!    the KoalaBear prime field (`p = 2^31 - 2^24 + 1`), verified with 128-bit bit-decomposition
//!    range proofs (4×26-bit + 1×24-bit limbs) and exact integer value conservation.
//! 2. **Zero Recipient Correlation:** Every output uses a fresh ML-KEM-768 encapsulation to derive
//!    a one-time `stealth_pk_hash` and fixed-size encrypted note (`EncryptedNote`). No static
//!    recipient address or static view tag ever appears on-chain; two transactions to the same or
//!    different users are statistically indistinguishable.
//! 3. **Zero Sender Correlation:** Spending publishes only 2 distinct unlinkable nullifiers
//!    (canonical 2-in/2-out shape hiding real input arity) against a historical depth-20 `note_root`
//!    anchor, proven in zero knowledge with `HidingFriPcs` + `MerkleTreeHidingMmcs` and zero trusted setup.
//! 4. **Unforgeable Anonymous Contract Calls:** Smart contracts only ever see a STARK-proven 32-byte
//!    `caller_tag` derived from the user's private `spend_key` and a hiding `attached_value_commitment`
//!    — never the user's real `fort1...` address or persistent ML-DSA-65 public key.

use crate::address::Address;
use crate::fuel::PqFuelSchedule;
use crate::pq::{
    random_bytes, sha3_256, shake256_xof, ExpandedKemDecapsulator, KemAlg, KemKeypair, PqKeypair,
    SigAlg, ACTIVE_KEM_ALG, KEM_ALG_ML_KEM_1024, ML_KEM_1024_CT_LEN, ML_KEM_768_CT_LEN,
};
use anyhow::{anyhow, bail, ensure, Result};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict,
    compute_custody_transform_context_hash_v2_raw, compute_custody_transform_context_hash_v3_raw,
    koala_asset_id_to_digest,
    koala_compute_note_commitment_bytes as compute_note_commitment_bytes,
    koala_compute_nullifier_bytes as compute_nullifier_bytes,
    koala_compute_value_commitment_bytes as compute_value_commitment_bytes,
    koala_derive_caller_tag_bytes as derive_caller_tag_bytes,
    koala_derive_spend_pk_bytes as derive_spend_pk_bytes,
    koala_derive_stealth_pk_hash_bytes as derive_stealth_pk_hash_bytes,
    koala_derive_stealth_tweak, koala_digest_to_bytes32, koala_empty_subtree_hashes,
    koala_merkle_hash_bytes32 as merkle_hash_bytes32, koala_tag_salt_to_digest,
    koala_target_contract_to_digest, prove_koala_caller_tag_auth_for_protocol,
    prove_koala_shielded_leaf_for_protocol, try_koala_derive_stealth_pk_hash_bytes,
    u128_to_limbs5, verify_koala_caller_tag_auth_for_protocol,
    verify_koala_shielded_leaf_for_protocol, KoalaDigest, KoalaOutputNote, KoalaPublic,
    KoalaSpendInput, KoalaWitness, KOALA_TREE_DEPTH as SHIELDED_TREE_DEPTH,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const NATIVE_FORT_ASSET_ID: [u8; 32] = [0u8; 32];
/// Canonical fixed shielded arity (`2` inputs / `2` outputs) so 1-in/1-out, 1-in/2-out,
/// and 2-in/2-out sends have identical on-chain shape and cannot be fingerprinted.
pub const CANONICAL_MIN_OUTPUTS: usize = 2;
pub const CANONICAL_SHIELDED_INPUTS: usize = 2;
/// Canonical ML-KEM-768 ciphertext size in bytes (NIST FIPS 203, legacy V8–V15).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = ML_KEM_768_CT_LEN;
/// Canonical ML-KEM-1024 ciphertext size in bytes (NIST FIPS 203, active Protocol V16+ / FIP-118).
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = ML_KEM_1024_CT_LEN;
/// Active Protocol V16+ KEM ciphertext size in bytes (`ML-KEM-1024`, `FIP-118` §3).
pub const ACTIVE_KEM_CIPHERTEXT_LEN: usize = ML_KEM_1024_CIPHERTEXT_LEN;
/// Fixed plaintext note payload size: value(16) + asset_id(32) + blinding(32) + memo(64) = 144 bytes.
pub const FIXED_NOTE_PLAINTEXT_LEN: usize = 16 + 32 + 32 + 64;
/// Canonical FIP-115 / FIP-118 caller-sealed output envelope size (`1,813` bytes):
/// `stealth_pk_hash(32) || blinding(32) || kem_alg(1 = 0x02) || kem_ct(1568) || ephemeral_tag(4) || mac(32) || ct(144)`.
pub const CUSTODY_SEALED_ENVELOPE_LEN: usize =
    32 + 32 + 1 + ML_KEM_1024_CIPHERTEXT_LEN + 4 + 32 + FIXED_NOTE_PLAINTEXT_LEN;
/// Shielded proof wire version for Fortitude v0.5.1 KoalaBear + Poseidon2 Plonky3 FRI ZK-STARK.
pub const SHIELDED_STARK_PROOF_VERSION: u8 = 3;
/// Shielded proof wire version for `FIP-103` Mode B0 zero-note authenticated `caller_tag`
/// KoalaBear Plonky3 FRI STARK (`FTL2PF01` 256-row ownership proof, zero input notes required).
pub const SHIELDED_CALLER_TAG_PROOF_VERSION: u8 = 4;

const ENC_NOTE_SINGLE_DOMAIN: &[u8] = b"fort:enc-note:v1:";
const ENC_NOTE_SINGLE_DOMAIN_V2: &[u8] = b"fort:enc-note:v2:";
const ENC_NOTE_SINGLE_DOMAIN_V3: &[u8] = b"fort:enc-note:v3:";
const ENC_NOTES_HASH_DOMAIN: &[u8] = b"fort:enc-notes:v1:";
const ENC_NOTES_HASH_DOMAIN_V2: &[u8] = b"fort:enc-notes:v2:";
const ETAG_DOMAIN: &[u8] = b"fort:etag:v1:";
const ENC_KEY_DOMAIN: &[u8] = b"fort:enc:v1:";
const MAC_DOMAIN: &[u8] = b"fort:mac:v1:";
const ENC_KEY_DOMAIN_V2: &[u8] = b"fort:enc:v2:";
const MAC_DOMAIN_V2: &[u8] = b"fort:mac:v2:";
const ETAG_DOMAIN_V2: &[u8] = b"fort:etag:v2:";
const ENC_KEY_DOMAIN_V3: &[u8] = b"fort:enc:v3:";
const MAC_DOMAIN_V3: &[u8] = b"fort:mac:v3:";
const ETAG_DOMAIN_V3: &[u8] = b"fort:etag:v3:";
const ENC_KEY_DOMAIN_V4: &[u8] = b"fort:enc:v4:";
const MAC_DOMAIN_V4: &[u8] = b"fort:mac:v4:";
const ETAG_DOMAIN_V4: &[u8] = b"fort:etag:v4:";
const KDF_SUBKEY_DOMAIN_V2: &[u8] = b"fort:kdf:subkey:v2:";
const WALLET_SPEND_KDF_LABEL: &[u8] = b"shielded-wallet:spend-key";
const WALLET_VIEWING_KDF_LABEL: &[u8] = b"shielded-wallet:mlkem1024-viewing";
const WALLET_IDENTITY_KDF_LABEL: &[u8] = b"shielded-wallet:mldsa65-identity";
const FRC135_ALIAS_KEY_DOMAIN: &[u8] = b"fort:frc135:alias-owner:v1:";
const PROOF_CHALLENGE_DOMAIN: &[u8] = b"fort:zk:fs:v2:";

fn default_payment_kem_alg() -> KemAlg {
    ACTIVE_KEM_ALG
}

fn default_note_kem_alg_byte() -> u8 {
    ACTIVE_KEM_ALG.to_byte()
}

/// Domain-separated SHAKE256 subkey derivation helper (`PQ-010`).
///
/// Rejects all-zero master seeds and empty domain labels, and length-frames `domain_label`
/// so distinct subsystems (wallet spend key, viewing key, identity key, faucet, alias keys)
/// never share keystream slices.
pub fn derive_subkey_seed(
    master: &[u8; 32],
    domain_label: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        master.iter().any(|&b| b != 0),
        "PQ-010: master seed cannot be all-zero"
    );
    ensure!(
        !domain_label.is_empty(),
        "PQ-010: KDF domain label must not be empty"
    );
    ensure!(out_len > 0, "PQ-010: KDF output length must be non-zero");
    let mut input = Zeroizing::new(Vec::with_capacity(
        KDF_SUBKEY_DOMAIN_V2.len() + 4 + domain_label.len() + 32 + 4,
    ));
    input.extend_from_slice(KDF_SUBKEY_DOMAIN_V2);
    input.extend_from_slice(&(domain_label.len() as u32).to_le_bytes());
    input.extend_from_slice(domain_label);
    input.extend_from_slice(master);
    input.extend_from_slice(&(out_len as u32).to_le_bytes());
    Ok(Zeroizing::new(shake256_xof(&input, out_len)))
}

/// Public payment coordinates for receiving shielded FORT without exposing an on-chain balance.
/// Senders use `(kem_alg, spend_pk, viewing_ek)` to derive a fresh one-time stealth note
/// cryptographically bound to the recipient's spending authority (`spend_key`) and KEM ID (`FIP-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPaymentAddress {
    /// Explicit FIP-118 KEM algorithm ID (`KemAlg::MlKem1024` for `forts3:`; legacy `MlKem768` for `forts2:`/`forts1:`).
    #[serde(default = "default_payment_kem_alg")]
    pub kem_alg: KemAlg,
    /// Human-readable Bech32m identifier derived from `canonical_public_payload()` (never placed on-chain!).
    pub display_id: Address,
    /// Public spending commitment `P2Sponge(DOM_SPEND_PK, spend_key)` bound into stealth notes.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub spend_pk: [u8; 32],
    /// FIPS 203 ML-KEM encapsulation key (`1,568 B` ML-KEM-1024 for `forts3:`, `1,184 B` legacy).
    #[serde(with = "crate::hex_serde::bytes")]
    pub viewing_ek: Vec<u8>,
}

/// Computes the canonical KoalaBear/Poseidon2 public spending commitment from a 32-byte `spend_key`.
pub fn derive_spend_pk(spend_key: &[u8; 32]) -> [u8; 32] {
    derive_spend_pk_bytes(spend_key)
}

pub fn derive_stealth_pk_hash(
    spend_pk: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    derive_stealth_pk_hash_bytes(spend_pk, shared_secret, blinding)
}

/// Complete post-quantum shielded wallet key material (kept strictly private on the user's device;
/// zeroized automatically on drop).
#[derive(Clone, Serialize, Deserialize)]
pub struct ShieldedWallet {
    /// Secret 32-byte nullifier / spending authority key.
    pub spend_key: [u8; 32],
    /// Post-quantum ML-KEM-768 viewing keypair for scanning & decrypting incoming notes.
    pub viewing_key: KemKeypair,
    /// Optional long-term ML-DSA-65 identity key (never revealed in shielded transactions!).
    pub identity_key: PqKeypair,
}

impl Drop for ShieldedWallet {
    fn drop(&mut self) {
        self.spend_key.zeroize();
    }
}

impl ZeroizeOnDrop for ShieldedWallet {}

impl std::fmt::Debug for ShieldedWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedWallet")
            .field("payment_id", &self.payment_address().display_id)
            .finish()
    }
}

impl ShieldedWallet {
    pub fn generate() -> Result<Self> {
        let spend_key = random_bytes::<32>()?;
        let viewing_key = KemKeypair::generate()?;
        let identity_key = PqKeypair::generate(SigAlg::MlDsa65)?;
        Ok(Self {
            spend_key,
            viewing_key,
            identity_key,
        })
    }

    /// Deterministic wallet derivation from a 32-byte master seed using the active Protocol V16 KEM
    /// (`KemAlg::MlKem1024`, `FIP-118`).
    pub fn from_master_seed(master: &[u8; 32]) -> Result<Self> {
        Self::from_master_seed_with_kem(master, ACTIVE_KEM_ALG)
    }

    /// Deterministic wallet derivation from a 32-byte master seed for an explicit [`KemAlg`]
    /// (retained for historical legacy `forts2:` cross-vector verification alongside `forts3:`).
    pub fn from_master_seed_with_kem(master: &[u8; 32], kem_alg: KemAlg) -> Result<Self> {
        // `[ZK-09]` Reject all-zero master seed to prevent accidental zero-entropy wallets.
        if master.iter().all(|&b| b == 0) {
            bail!("master seed cannot be all-zero");
        }
        let expanded = Zeroizing::new(shake256_xof(master, 32 + 64 + 32));
        let spend_key: [u8; 32] = expanded[0..32].try_into().unwrap();
        // `PQ-010`: Separate ML-KEM `(d, z)` seed material across KEM algorithms (`kem_alg.to_byte()`),
        // preserving exact legacy `MlKem768` derivation for historical `forts2:` cross-vectors.
        let viewing_key = match kem_alg {
            KemAlg::MlKem768 => KemKeypair::from_seed_with_alg(kem_alg, &expanded[32..96])?,
            other => {
                let mut tagged_in = Zeroizing::new(Vec::with_capacity(17 + 1 + 64));
                tagged_in.extend_from_slice(b"fort:kem:seed:v2:");
                tagged_in.push(other.to_byte());
                tagged_in.extend_from_slice(&expanded[32..96]);
                let tagged_seed = Zeroizing::new(shake256_xof(&tagged_in, 64));
                KemKeypair::from_seed_with_alg(other, &tagged_seed)?
            }
        };
        let identity_key = PqKeypair::from_seed(SigAlg::MlDsa65, &expanded[96..128])?;
        Ok(Self {
            spend_key,
            viewing_key,
            identity_key,
        })
    }

    /// Derives a `ShieldedWallet` from a 32-byte master seed using explicit per-subkey KDF domain
    /// separation (`PQ-010`) with automatic zeroization of all intermediate key material.
    pub fn from_master_seed_v2(master: &[u8; 32]) -> Result<Self> {
        Self::from_master_seed_domain_separated(master, b"default")
    }

    /// Derives a context- and subkey-domain-separated `ShieldedWallet` (`PQ-010`), e.g. allowing
    /// faucets, relays, and per-network wallets to isolate every subkey cleanly under `context_domain`.
    pub fn from_master_seed_domain_separated(
        master: &[u8; 32],
        context_domain: &[u8],
    ) -> Result<Self> {
        ensure!(
            !context_domain.is_empty(),
            "PQ-010: wallet derivation context_domain must not be empty"
        );
        let scoped_master_vec = derive_subkey_seed(master, context_domain, 32)?;
        let scoped_master = Zeroizing::new(<[u8; 32]>::try_from(scoped_master_vec.as_slice()).unwrap());
        let spend_vec = derive_subkey_seed(&scoped_master, WALLET_SPEND_KDF_LABEL, 32)?;
        let view_vec = derive_subkey_seed(&scoped_master, WALLET_VIEWING_KDF_LABEL, 64)?;
        let id_vec = derive_subkey_seed(&scoped_master, WALLET_IDENTITY_KDF_LABEL, 32)?;
        let mut spend_key = [0u8; 32];
        spend_key.copy_from_slice(&spend_vec);
        let viewing_key = KemKeypair::from_seed(&view_vec)?;
        let identity_key = PqKeypair::from_seed(SigAlg::MlDsa65, &id_vec)?;
        Ok(Self {
            spend_key,
            viewing_key,
            identity_key,
        })
    }

    /// Derives an unlinkable per-alias ML-DSA-65 `ownerPk` keypair for `FRC-135` alias
    /// registration (`PRIVACY-008`), preventing cross-alias correlation from reusing the wallet's
    /// primary `identity_key`.
    pub fn derive_alias_identity_key(&self, alias_context: &[u8]) -> Result<PqKeypair> {
        ensure!(
            !alias_context.is_empty(),
            "PRIVACY-008: alias_context must not be empty"
        );
        let mut label = Vec::with_capacity(FRC135_ALIAS_KEY_DOMAIN.len() + alias_context.len());
        label.extend_from_slice(FRC135_ALIAS_KEY_DOMAIN);
        label.extend_from_slice(alias_context);
        let seed = derive_subkey_seed(&self.spend_key, &label, 32)?;
        PqKeypair::from_seed(SigAlg::MlDsa65, &seed)
    }

    pub fn spend_pk(&self) -> [u8; 32] {
        derive_spend_pk(&self.spend_key)
    }

    pub fn payment_address(&self) -> ShieldedPaymentAddress {
        let spend_pk = self.spend_pk();
        let kem_alg = self.viewing_key.alg;
        let mut tmp = ShieldedPaymentAddress {
            kem_alg,
            display_id: Address::ZERO,
            spend_pk,
            viewing_ek: self.viewing_key.encapsulation_key.clone(),
        };
        let public = tmp.canonical_public_payload();
        tmp.display_id = Address::from_pubkey(&public);
        tmp
    }

    /// Computes a STARK-provable anonymous 32-byte `caller_tag` for a contract invocation.
    ///
    /// - When `unlinkable_salt` is `Some(salt)`: produces a fresh one-time pseudonym unlinkable
    ///   across all calls.
    /// - When `unlinkable_salt` is `None`: produces a deterministic contract-scoped pseudonym
    ///   for stateful per-user storage within `contract_addr` ONLY (unlinkable across contracts,
    ///   unlinkable to `fort1...`, and unforgeable without `spend_key` because the STARK proves it).
    pub fn derive_caller_tag(
        &self,
        contract_addr: &Address,
        unlinkable_salt: Option<[u8; 32]>,
    ) -> [u8; 32] {
        derive_caller_tag_bytes(
            &self.spend_key,
            contract_addr.as_bytes(),
            unlinkable_salt.as_ref(),
        )
    }

    /// Computes the unlinkable Poseidon2-16 nullifier for a note owned by this wallet.
    pub fn nullifier_for(&self, note: &ShieldedNote) -> [u8; 32] {
        note.nullifier(&self.spend_key)
    }

    /// Builds a zero-value dummy spend witness (with a fresh unlinkable dummy nullifier)
    /// to pad 1-input shielded transactions up to canonical 2-input arity.
    pub fn dummy_spend(&self) -> Result<(SpendWitness, [u8; 32])> {
        let shared_secret = random_bytes::<32>()?;
        let blinding = random_bytes::<32>()?;
        let stealth_pk_hash =
            derive_stealth_pk_hash_bytes(&self.spend_pk(), &shared_secret, &blinding);
        let note = ShieldedNote {
            value: 0,
            stealth_pk_hash,
            asset_id: NATIVE_FORT_ASSET_ID,
            blinding,
            memo: vec![0u8; 64],
            shared_secret,
        };
        let nf = note.nullifier(&self.spend_key);
        let zeros = koala_empty_subtree_hashes();
        let siblings = (0..SHIELDED_TREE_DEPTH)
            .map(|lvl| (true, koala_digest_to_bytes32(&zeros[lvl])))
            .collect();
        Ok((
            SpendWitness {
                note,
                merkle_path: NoteMerklePath {
                    leaf_index: 0,
                    siblings,
                },
                active: false,
            },
            nf,
        ))
    }

    /// Attempts to scan and decrypt a legacy `v1` `(commitment, EncryptedNote)` pair.
    /// Returns `Some(ShieldedNote)` iff this wallet is the intended recipient (`spend_pk` + `viewing_key`).
    pub fn try_open_note(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
    ) -> Option<ShieldedNote> {
        encrypted.try_open(&self.viewing_key, &self.spend_pk(), expected_commitment)
    }

    /// Attempts to decrypt a `v2` chain- and commitment-bound `(commitment, EncryptedNote)` (`PQ-009`).
    pub fn try_open_note_v2(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
        chain_id: u64,
    ) -> Option<ShieldedNote> {
        encrypted.try_open_v2(&self.viewing_key, &self.spend_pk(), chain_id, expected_commitment)
    }

    /// Dual-mode decryption (`PQ-009`): attempts `v2` (chain- and commitment-bound) first and falls
    /// back to legacy `v1` so wallets seamlessly discover notes sealed under either AEAD version.
    pub fn try_open_note_compat(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
        chain_id: u64,
    ) -> Option<ShieldedNote> {
        self.try_open_note_v2(expected_commitment, encrypted, chain_id)
            .or_else(|| self.try_open_note(expected_commitment, encrypted))
    }

    /// Creates a reusable `NoteScanner` with a pre-expanded ML-KEM-768 decapsulation key
    /// for 10x+ faster parallel scanning over large note sets (`[P-05]`).
    pub fn scanner(&self) -> Result<NoteScanner> {
        Ok(NoteScanner {
            decapsulator: self.viewing_key.expand_decapsulation_key()?,
            spend_pk: self.spend_pk(),
        })
    }
}

/// High-throughput shielded note scanner that expands the ML-KEM-768 decapsulation key once
/// and scans batches of notes in parallel across CPU cores via `rayon` (`[P-05]`).
pub struct NoteScanner {
    decapsulator: ExpandedKemDecapsulator,
    spend_pk: [u8; 32],
}

impl NoteScanner {
    pub fn try_open_note(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
    ) -> Option<ShieldedNote> {
        encrypted.try_open_with_decapsulator(&self.decapsulator, &self.spend_pk, expected_commitment)
    }

    /// High-throughput `v2` decryption bound to `(chain_id, expected_commitment)` (`PQ-009`).
    pub fn try_open_note_v2(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
        chain_id: u64,
    ) -> Option<ShieldedNote> {
        encrypted.try_open_v2_with_decapsulator(
            &self.decapsulator,
            &self.spend_pk,
            chain_id,
            expected_commitment,
        )
    }

    /// Dual-mode high-throughput decryption (`PQ-009`): attempts `v2` first, then legacy `v1`,
    /// reusing a single ML-KEM-768 decapsulation across both checks!
    pub fn try_open_note_compat(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
        chain_id: u64,
    ) -> Option<ShieldedNote> {
        encrypted.try_open_compat_with_decapsulator(
            &self.decapsulator,
            &self.spend_pk,
            chain_id,
            expected_commitment,
        )
    }

    /// Scans a slice of legacy `v1` `(commitment, EncryptedNote)` pairs concurrently across all CPU cores.
    pub fn scan_notes_parallel(
        &self,
        notes: &[([u8; 32], EncryptedNote)],
    ) -> Vec<(usize, ShieldedNote)> {
        notes
            .par_iter()
            .enumerate()
            .filter_map(|(idx, (cm, enc))| {
                self.try_open_note(cm, enc).map(|note| (idx, note))
            })
            .collect()
    }

    /// Scans a slice of `(commitment, EncryptedNote)` pairs concurrently across all CPU cores,
    /// supporting both `v2` (bound to `chain_id`) and legacy `v1` notes (`PQ-009`).
    pub fn scan_notes_parallel_compat(
        &self,
        notes: &[([u8; 32], EncryptedNote)],
        chain_id: u64,
    ) -> Vec<(usize, ShieldedNote)> {
        notes
            .par_iter()
            .enumerate()
            .filter_map(|(idx, (cm, enc))| {
                self.try_open_note_compat(cm, enc, chain_id)
                    .map(|note| (idx, note))
            })
            .collect()
    }
}

/// Plaintext shielded note (strictly off-chain private witness: only visible to sender during
/// creation and recipient after ML-KEM-768 decryption; zeroized automatically on drop; redacted
/// `Debug` omits secret `blinding` and `shared_secret` fields per `PQ-009` / `Grok PQ-001`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedNote {
    /// Amount in smallest indivisible base units (`u128`, integer-only).
    pub value: u128,
    /// Fresh one-time Poseidon2 stealth owner hash derived from `(spend_pk, shared_secret, blinding)`.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub stealth_pk_hash: [u8; 32],
    /// Asset identifier (`NATIVE_FORT_ASSET_ID` = all-zero for native `FORT`).
    #[serde(with = "crate::hex_serde::bytes32")]
    pub asset_id: [u8; 32],
    /// 32-byte hiding blinding factor.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub blinding: [u8; 32],
    /// Fixed 64-byte padded private memo.
    #[serde(with = "crate::hex_serde::bytes")]
    pub memo: Vec<u8>,
    /// Private ML-KEM-768 shared secret (used locally by the recipient's STARK prover to prove
    /// `stealth_pk_hash` ownership; never placed on-chain!).
    #[serde(default, with = "crate::hex_serde::bytes32")]
    pub shared_secret: [u8; 32],
}

impl std::fmt::Debug for ShieldedNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedNote")
            .field("value", &self.value)
            .field("stealth_pk_hash", &hex::encode(self.stealth_pk_hash))
            .field("asset_id", &hex::encode(self.asset_id))
            .field("blinding", &"[REDACTED]")
            .field("memo_len", &self.memo.len())
            .field("shared_secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ShieldedNote {
    fn drop(&mut self) {
        self.value.zeroize();
        self.blinding.zeroize();
        self.memo.zeroize();
        self.shared_secret.zeroize();
    }
}

impl ZeroizeOnDrop for ShieldedNote {}

impl ShieldedNote {
    /// Computes the canonical algebraic KoalaBear/Poseidon2 note commitment.
    pub fn commitment(&self) -> [u8; 32] {
        compute_note_commitment(
            self.value,
            &self.stealth_pk_hash,
            &self.asset_id,
            &self.blinding,
        )
    }

    /// Computes the unlinkable Poseidon2 nullifier that marks this note spent without revealing `commitment`.
    pub fn nullifier(&self, spend_key: &[u8; 32]) -> [u8; 32] {
        compute_nullifier_bytes(spend_key, &self.commitment())
    }
}

/// Pure function computing canonical KoalaBear/Poseidon2 note commitment.
pub fn compute_note_commitment(
    value: u128,
    stealth_pk_hash: &[u8; 32],
    asset_id: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    compute_note_commitment_bytes(value, stealth_pk_hash, asset_id, blinding)
}

/// Computes a hiding KoalaBear/Poseidon2 commitment to an attached contract call value.
pub fn compute_value_commitment(value: u128, blinding: &[u8; 32]) -> [u8; 32] {
    compute_value_commitment_bytes(value, blinding)
}

fn derive_ephemeral_tag(shared_secret: &[u8; 32]) -> [u8; 4] {
    let mut buf = Zeroizing::new(Vec::with_capacity(ETAG_DOMAIN.len() + 32));
    buf.extend_from_slice(ETAG_DOMAIN);
    buf.extend_from_slice(shared_secret);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

fn derive_keystream(shared_secret: &[u8; 32], len: usize) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(ENC_KEY_DOMAIN.len() + 32));
    buf.extend_from_slice(ENC_KEY_DOMAIN);
    buf.extend_from_slice(shared_secret);
    Zeroizing::new(shake256_xof(&buf, len))
}

fn compute_note_mac(shared_secret: &[u8; 32], kem_ct: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        MAC_DOMAIN.len() + 32 + kem_ct.len() + ciphertext.len(),
    ));
    buf.extend_from_slice(MAC_DOMAIN);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ciphertext);
    sha3_256(&buf)
}

fn derive_ephemeral_tag_v2(
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
) -> [u8; 4] {
    let mut buf = Zeroizing::new(Vec::with_capacity(ETAG_DOMAIN_V2.len() + 32 + 8 + 32));
    buf.extend_from_slice(ETAG_DOMAIN_V2);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

fn derive_keystream_v2(
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
    kem_ct: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        ENC_KEY_DOMAIN_V2.len() + 32 + 8 + 32 + kem_ct.len(),
    ));
    buf.extend_from_slice(ENC_KEY_DOMAIN_V2);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    buf.extend_from_slice(kem_ct);
    Zeroizing::new(shake256_xof(&buf, len))
}

fn compute_note_mac_v2(
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
    kem_ct: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        MAC_DOMAIN_V2.len() + 32 + 8 + 32 + kem_ct.len() + ciphertext.len(),
    ));
    buf.extend_from_slice(MAC_DOMAIN_V2);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ciphertext);
    sha3_256(&buf)
}

fn derive_ephemeral_tag_v3(kem_alg: u8, shared_secret: &[u8; 32], kem_ct: &[u8]) -> [u8; 4] {
    let mut buf = Zeroizing::new(Vec::with_capacity(ETAG_DOMAIN_V3.len() + 1 + 32 + kem_ct.len()));
    buf.extend_from_slice(ETAG_DOMAIN_V3);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

fn derive_keystream_v3(
    kem_alg: u8,
    shared_secret: &[u8; 32],
    kem_ct: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(ENC_KEY_DOMAIN_V3.len() + 1 + 32 + kem_ct.len()));
    buf.extend_from_slice(ENC_KEY_DOMAIN_V3);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    Zeroizing::new(shake256_xof(&buf, len))
}

fn compute_note_mac_v3(
    kem_alg: u8,
    shared_secret: &[u8; 32],
    kem_ct: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        MAC_DOMAIN_V3.len() + 1 + 32 + kem_ct.len() + ciphertext.len(),
    ));
    buf.extend_from_slice(MAC_DOMAIN_V3);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ciphertext);
    sha3_256(&buf)
}

fn derive_ephemeral_tag_v4(
    kem_alg: u8,
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
    kem_ct: &[u8],
) -> [u8; 4] {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        ETAG_DOMAIN_V4.len() + 1 + 32 + 8 + 32 + kem_ct.len(),
    ));
    buf.extend_from_slice(ETAG_DOMAIN_V4);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    buf.extend_from_slice(kem_ct);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

fn derive_keystream_v4(
    kem_alg: u8,
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
    kem_ct: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        ENC_KEY_DOMAIN_V4.len() + 1 + 32 + 8 + 32 + kem_ct.len(),
    ));
    buf.extend_from_slice(ENC_KEY_DOMAIN_V4);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    buf.extend_from_slice(kem_ct);
    Zeroizing::new(shake256_xof(&buf, len))
}

fn compute_note_mac_v4(
    kem_alg: u8,
    shared_secret: &[u8; 32],
    chain_id: u64,
    note_commitment: &[u8; 32],
    kem_ct: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        MAC_DOMAIN_V4.len() + 1 + 32 + 8 + 32 + kem_ct.len() + ciphertext.len(),
    ));
    buf.extend_from_slice(MAC_DOMAIN_V4);
    buf.push(kem_alg);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(note_commitment);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ciphertext);
    sha3_256(&buf)
}

/// Fixed-size, post-quantum encrypted note envelope stored on-chain (`FIP-118` §5).
///
/// Contains ZERO recipient address, ZERO static view tag, and ZERO plaintext amount.
/// Carries an explicit `kem_alg` header byte (`0x02` = ML-KEM-1024 on Protocol V16+) bound into
/// `canonical_hash()`, keystream KDF, ephemeral tag, and authentication MAC. Every active-epoch
/// `EncryptedNote` has identical byte length (`1 + 1568 + 4 + 144 + 32`), preserving a single
/// undivided anonymity set per epoch (`FIP-118` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedNote {
    /// Explicit FIP-118 KEM algorithm header ID (`0x02` = ML-KEM-1024 on V16+; `0x01` = legacy ML-KEM-768).
    #[serde(default = "default_note_kem_alg_byte")]
    pub kem_alg: u8,
    /// Fresh FIPS 203 ML-KEM ciphertext (`1,568` bytes for ML-KEM-1024; `1,088` bytes legacy).
    #[serde(with = "crate::hex_serde::bytes")]
    pub kem_ciphertext: Vec<u8>,
    /// Per-transaction uniformly random 4-byte tag derived from `(kem_alg, shared_secret, kem_ct[, chain_id, cm])`.
    #[serde(with = "crate::hex_serde::bytes4")]
    pub ephemeral_tag: [u8; 4],
    /// Fixed 144-byte SHAKE256-CTR ciphertext of `(value_le || asset_id || blinding || memo_64)`.
    #[serde(with = "crate::hex_serde::bytes")]
    pub ciphertext: Vec<u8>,
    /// 32-byte SHA3-256 authentication tag binding `kem_alg`, `shared_secret`, `kem_ciphertext`, and `ciphertext`.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub mac: [u8; 32],
}

impl EncryptedNote {
    /// Seals a new shielded note for `recipient` using a fresh FIPS 203 ML-KEM encapsulation
    /// under `recipient.kem_alg` (`ML-KEM-1024` for `forts3:` on Protocol V16+), binding `kem_alg`
    /// and `kem_ciphertext` into keystream, ephemeral tag, and MAC (`FIP-118`, `ZK-H01`).
    pub fn seal(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
    ) -> Result<(ShieldedNote, Self)> {
        let _ = bytes32_to_koala_strict(&recipient.spend_pk)
            .map_err(|e| anyhow!("cannot seal note to non-KoalaBear spend_pk: {e}"))?;
        if memo.len() > 64 {
            bail!(
                "encrypted note memo length {} exceeds 64-byte maximum",
                memo.len()
            );
        }
        let (kem_ciphertext, shared_secret) =
            KemKeypair::encapsulate_with_alg(recipient.kem_alg, &recipient.viewing_ek)?;
        let shared_secret = Zeroizing::new(shared_secret);
        let blinding = Zeroizing::new(random_bytes::<32>()?);
        Self::seal_with_shared_secret(
            recipient,
            value,
            asset_id,
            memo,
            kem_ciphertext,
            *shared_secret,
            *blinding,
        )
    }

    /// Validates exact canonical `EncryptedNote` wire sizes for the active Protocol V16 epoch
    /// (`kem_alg == 0x02` `ML-KEM-1024`, `1,568 B` CT, `144 B` payload) per the `FIP-118` §3
    /// Single-KEM-Per-Epoch Anonymity-Set Rule (`ZK-001`, `MONETARY-014`).
    pub fn validate_canonical_wire_sizes(&self) -> Result<()> {
        self.validate_canonical_wire_sizes_for_alg(ACTIVE_KEM_ALG)
    }

    /// Validates exact canonical `EncryptedNote` wire sizes for the sole active KEM permitted at
    /// `protocol_version` (`FIP-118` §3: `ML-KEM-1024` for `V16+`, legacy `ML-KEM-768` for `< V16`).
    pub fn validate_canonical_wire_sizes_for_protocol(&self, protocol_version: u32) -> Result<()> {
        self.validate_canonical_wire_sizes_for_alg(KemAlg::active_for_protocol(protocol_version))
    }

    /// Validates exact `kem_alg` header byte and exact ciphertext/payload byte lengths for `expected_alg`.
    pub fn validate_canonical_wire_sizes_for_alg(&self, expected_alg: KemAlg) -> Result<()> {
        ensure!(
            self.kem_alg == expected_alg.to_byte(),
            "FIP-118: EncryptedNote kem_alg 0x{:02x} != active epoch KEM {} (0x{:02x})",
            self.kem_alg,
            expected_alg.as_str(),
            expected_alg.to_byte()
        );
        let expected_ct_len = expected_alg.ct_len();
        ensure!(
            self.kem_ciphertext.len() == expected_ct_len,
            "EncryptedNote kem_ciphertext length {} != canonical {} for {}",
            self.kem_ciphertext.len(),
            expected_ct_len,
            expected_alg.as_str()
        );
        ensure!(
            self.ciphertext.len() == FIXED_NOTE_PLAINTEXT_LEN,
            "EncryptedNote ciphertext length {} != canonical {FIXED_NOTE_PLAINTEXT_LEN}",
            self.ciphertext.len()
        );
        Ok(())
    }

    /// Seals a new shielded note binding `kem_alg`, `chain_id`, `note_commitment`, and
    /// `kem_ciphertext` into BOTH the keystream and authentication MAC (`PQ-009`, `FIP-118`).
    pub fn seal_v2(
        recipient: &ShieldedPaymentAddress,
        chain_id: u64,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
    ) -> Result<(ShieldedNote, Self)> {
        let _ = bytes32_to_koala_strict(&recipient.spend_pk)
            .map_err(|e| anyhow!("cannot seal note to non-KoalaBear spend_pk: {e}"))?;
        if memo.len() > 64 {
            bail!(
                "encrypted note memo length {} exceeds 64-byte maximum",
                memo.len()
            );
        }
        let (kem_ciphertext, shared_secret) =
            KemKeypair::encapsulate_with_alg(recipient.kem_alg, &recipient.viewing_ek)?;
        let shared_secret = Zeroizing::new(shared_secret);
        let blinding = Zeroizing::new(random_bytes::<32>()?);
        let stealth_pk_hash =
            try_koala_derive_stealth_pk_hash_bytes(&recipient.spend_pk, &shared_secret, &blinding)
                .map_err(|e| anyhow!("invalid recipient spend_pk: {e}"))?;

        let mut padded_memo = Zeroizing::new([0u8; 64]);
        padded_memo[..memo.len()].copy_from_slice(memo);
        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding: *blinding,
            memo: padded_memo.to_vec(),
            shared_secret: *shared_secret,
        };
        let note_cm = note.commitment();

        let mut plaintext = Zeroizing::new(Vec::with_capacity(FIXED_NOTE_PLAINTEXT_LEN));
        plaintext.extend_from_slice(&value.to_le_bytes());
        plaintext.extend_from_slice(&asset_id);
        plaintext.extend_from_slice(&*blinding);
        plaintext.extend_from_slice(&*padded_memo);

        let kem_alg_byte = recipient.kem_alg.to_byte();
        let (keystream, ephemeral_tag, mac, ciphertext) = match recipient.kem_alg {
            KemAlg::MlKem1024 => {
                let ks = derive_keystream_v4(
                    kem_alg_byte,
                    &shared_secret,
                    chain_id,
                    &note_cm,
                    &kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                );
                let ct: Vec<u8> = plaintext.iter().zip(ks.iter()).map(|(p, k)| p ^ k).collect();
                let etag = derive_ephemeral_tag_v4(
                    kem_alg_byte,
                    &shared_secret,
                    chain_id,
                    &note_cm,
                    &kem_ciphertext,
                );
                let mac = compute_note_mac_v4(
                    kem_alg_byte,
                    &shared_secret,
                    chain_id,
                    &note_cm,
                    &kem_ciphertext,
                    &ct,
                );
                (ks, etag, mac, ct)
            }
            KemAlg::MlKem768 => {
                let ks = derive_keystream_v2(
                    &shared_secret,
                    chain_id,
                    &note_cm,
                    &kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                );
                let ct: Vec<u8> = plaintext.iter().zip(ks.iter()).map(|(p, k)| p ^ k).collect();
                let etag = derive_ephemeral_tag_v2(&shared_secret, chain_id, &note_cm);
                let mac = compute_note_mac_v2(
                    &shared_secret,
                    chain_id,
                    &note_cm,
                    &kem_ciphertext,
                    &ct,
                );
                (ks, etag, mac, ct)
            }
        };
        drop(keystream);
        Ok((
            note,
            Self {
                kem_alg: kem_alg_byte,
                kem_ciphertext,
                ephemeral_tag,
                ciphertext,
                mac,
            },
        ))
    }

    /// Decrypts a chain- and commitment-bound `EncryptedNote` (`v4` for ML-KEM-1024, `v2` for legacy ML-KEM-768).
    pub fn try_open_v2(
        &self,
        viewing_key: &KemKeypair,
        spend_pk: &[u8; 32],
        chain_id: u64,
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        if self.validate_canonical_wire_sizes_for_alg(viewing_key.alg).is_err() {
            return None;
        }
        let shared_secret = Zeroizing::new(viewing_key.decapsulate(&self.kem_ciphertext).ok()?);
        self.try_open_v2_with_shared_secret(
            viewing_key.alg,
            &shared_secret,
            spend_pk,
            chain_id,
            expected_commitment,
        )
    }

    /// High-throughput `v4`/`v2` decryption using a pre-expanded `ExpandedKemDecapsulator` (`PQ-009`, `FIP-118`).
    pub fn try_open_v2_with_decapsulator(
        &self,
        decapsulator: &ExpandedKemDecapsulator,
        spend_pk: &[u8; 32],
        chain_id: u64,
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        let alg = decapsulator.alg();
        if self.validate_canonical_wire_sizes_for_alg(alg).is_err() {
            return None;
        }
        let shared_secret = Zeroizing::new(decapsulator.decapsulate(&self.kem_ciphertext).ok()?);
        self.try_open_v2_with_shared_secret(
            alg,
            &shared_secret,
            spend_pk,
            chain_id,
            expected_commitment,
        )
    }

    /// Dual-mode decryption reusing a single ML-KEM decapsulation: tries chain-bound (`v4`/`v2`)
    /// first, then standard (`v3`/`v1`), strictly requiring `self.kem_alg == decapsulator.alg()`.
    pub fn try_open_compat_with_decapsulator(
        &self,
        decapsulator: &ExpandedKemDecapsulator,
        spend_pk: &[u8; 32],
        chain_id: u64,
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        let alg = decapsulator.alg();
        if self.validate_canonical_wire_sizes_for_alg(alg).is_err() {
            return None;
        }
        let shared_secret = Zeroizing::new(decapsulator.decapsulate(&self.kem_ciphertext).ok()?);
        if let Some(n) = self.try_open_v2_with_shared_secret(
            alg,
            &shared_secret,
            spend_pk,
            chain_id,
            expected_commitment,
        ) {
            return Some(n);
        }
        self.try_open_with_shared_secret(alg, &shared_secret, spend_pk, expected_commitment)
    }

    fn try_open_v2_with_shared_secret(
        &self,
        alg: KemAlg,
        shared_secret: &[u8; 32],
        spend_pk: &[u8; 32],
        chain_id: u64,
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        if self.kem_alg != alg.to_byte() || self.ciphertext.len() != FIXED_NOTE_PLAINTEXT_LEN {
            return None;
        }
        let (tag_ok, mac_ok, keystream) = match alg {
            KemAlg::MlKem1024 => {
                let tag_ok = derive_ephemeral_tag_v4(
                    self.kem_alg,
                    shared_secret,
                    chain_id,
                    expected_commitment,
                    &self.kem_ciphertext,
                )
                .ct_eq(&self.ephemeral_tag);
                let mac_ok = compute_note_mac_v4(
                    self.kem_alg,
                    shared_secret,
                    chain_id,
                    expected_commitment,
                    &self.kem_ciphertext,
                    &self.ciphertext,
                )
                .ct_eq(&self.mac);
                if !bool::from(tag_ok & mac_ok) {
                    return None;
                }
                let ks = derive_keystream_v4(
                    self.kem_alg,
                    shared_secret,
                    chain_id,
                    expected_commitment,
                    &self.kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                );
                (tag_ok, mac_ok, ks)
            }
            KemAlg::MlKem768 => {
                let tag_ok = derive_ephemeral_tag_v2(shared_secret, chain_id, expected_commitment)
                    .ct_eq(&self.ephemeral_tag);
                let mac_ok = compute_note_mac_v2(
                    shared_secret,
                    chain_id,
                    expected_commitment,
                    &self.kem_ciphertext,
                    &self.ciphertext,
                )
                .ct_eq(&self.mac);
                if !bool::from(tag_ok & mac_ok) {
                    return None;
                }
                let ks = derive_keystream_v2(
                    shared_secret,
                    chain_id,
                    expected_commitment,
                    &self.kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                );
                (tag_ok, mac_ok, ks)
            }
        };
        let _ = (tag_ok, mac_ok);
        let plaintext = Zeroizing::new(
            self.ciphertext
                .iter()
                .zip(keystream.iter())
                .map(|(c, k)| c ^ k)
                .collect::<Vec<u8>>(),
        );
        let value = u128::from_le_bytes(plaintext[0..16].try_into().ok()?);
        let asset_id: [u8; 32] = plaintext[16..48].try_into().ok()?;
        let blinding: [u8; 32] = plaintext[48..80].try_into().ok()?;
        let memo = plaintext[80..144].to_vec();
        let stealth_pk_hash =
            try_koala_derive_stealth_pk_hash_bytes(spend_pk, shared_secret, &blinding).ok()?;
        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo,
            shared_secret: *shared_secret,
        };
        if bool::from(note.commitment().ct_eq(expected_commitment)) {
            Some(note)
        } else {
            None
        }
    }

    /// Deterministically seals a shielded note from explicit consensus-derived `(kem_seed, blinding)`
    /// using FIPS 203 deterministic ML-KEM encapsulation (`[S-02]`, `FIP-118`), guaranteeing bit-for-bit
    /// identical `note_commitment`, `encrypted_note`, and `note_root` across all validators & replays.
    pub fn seal_deterministic(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
        kem_seed: &[u8; 32],
        blinding: [u8; 32],
    ) -> Result<(ShieldedNote, Self)> {
        let _ = bytes32_to_koala_strict(&recipient.spend_pk)
            .map_err(|e| anyhow!("cannot seal note to non-KoalaBear spend_pk: {e}"))?;
        if memo.len() > 64 {
            bail!(
                "encrypted note memo length {} exceeds 64-byte maximum",
                memo.len()
            );
        }
        let (kem_ciphertext, shared_secret) = KemKeypair::encapsulate_deterministic_with_alg(
            recipient.kem_alg,
            &recipient.viewing_ek,
            kem_seed,
        )?;
        let shared_secret = Zeroizing::new(shared_secret);
        let blinding = Zeroizing::new(blinding);
        Self::seal_with_shared_secret(
            recipient,
            value,
            asset_id,
            memo,
            kem_ciphertext,
            *shared_secret,
            *blinding,
        )
    }

    fn seal_with_shared_secret(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
        kem_ciphertext: Vec<u8>,
        shared_secret: [u8; 32],
        blinding: [u8; 32],
    ) -> Result<(ShieldedNote, Self)> {
        let stealth_pk_hash =
            try_koala_derive_stealth_pk_hash_bytes(&recipient.spend_pk, &shared_secret, &blinding)
                .map_err(|e| anyhow!("invalid recipient spend_pk: {e}"))?;

        let mut padded_memo = Zeroizing::new([0u8; 64]);
        padded_memo[..memo.len()].copy_from_slice(memo);

        let mut plaintext = Zeroizing::new(Vec::with_capacity(FIXED_NOTE_PLAINTEXT_LEN));
        plaintext.extend_from_slice(&value.to_le_bytes());
        plaintext.extend_from_slice(&asset_id);
        plaintext.extend_from_slice(&blinding);
        plaintext.extend_from_slice(&*padded_memo);
        debug_assert_eq!(plaintext.len(), FIXED_NOTE_PLAINTEXT_LEN);

        let kem_alg_byte = recipient.kem_alg.to_byte();
        let (ciphertext, ephemeral_tag, mac) = match recipient.kem_alg {
            KemAlg::MlKem1024 => {
                let keystream = derive_keystream_v3(
                    kem_alg_byte,
                    &shared_secret,
                    &kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                );
                let ct: Vec<u8> = plaintext
                    .iter()
                    .zip(keystream.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                let etag = derive_ephemeral_tag_v3(kem_alg_byte, &shared_secret, &kem_ciphertext);
                let mac = compute_note_mac_v3(kem_alg_byte, &shared_secret, &kem_ciphertext, &ct);
                (ct, etag, mac)
            }
            KemAlg::MlKem768 => {
                let keystream = derive_keystream(&shared_secret, FIXED_NOTE_PLAINTEXT_LEN);
                let ct: Vec<u8> = plaintext
                    .iter()
                    .zip(keystream.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                let etag = derive_ephemeral_tag(&shared_secret);
                let mac = compute_note_mac(&shared_secret, &kem_ciphertext, &ct);
                (ct, etag, mac)
            }
        };

        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo: padded_memo.to_vec(),
            shared_secret,
        };

        Ok((
            note,
            Self {
                kem_alg: kem_alg_byte,
                kem_ciphertext,
                ephemeral_tag,
                ciphertext,
                mac,
            },
        ))
    }

    /// Creates an indistinguishable zero-value decoy/padding note encrypted to a fresh throwaway
    /// active Protocol V16 `ML-KEM-1024` key so transaction output arity never leaks recipient count.
    pub fn seal_decoy() -> Result<(ShieldedNote, Self)> {
        let throwaway = KemKeypair::generate()?;
        let dummy_sk = Zeroizing::new(random_bytes::<32>()?);
        let dummy_spend_pk = derive_spend_pk(&dummy_sk);
        let dummy_addr = ShieldedPaymentAddress {
            kem_alg: throwaway.alg,
            display_id: Address::ZERO,
            spend_pk: dummy_spend_pk,
            viewing_ek: throwaway.encapsulation_key.clone(),
        };
        Self::seal(&dummy_addr, 0, NATIVE_FORT_ASSET_ID, &[])
    }

    /// Computes a canonical binary digest over a single encrypted note envelope (prevents relayer
    /// malleability and KEM algorithm-ID stripping/downgrade, `FIP-118` §5).
    pub fn canonical_hash(&self) -> [u8; 32] {
        if self.kem_alg >= KEM_ALG_ML_KEM_1024 {
            let mut buf = Vec::with_capacity(
                ENC_NOTE_SINGLE_DOMAIN_V2.len()
                    + 1
                    + 4
                    + self.kem_ciphertext.len()
                    + 4
                    + 4
                    + self.ciphertext.len()
                    + 32,
            );
            buf.extend_from_slice(ENC_NOTE_SINGLE_DOMAIN_V2);
            buf.push(self.kem_alg);
            buf.extend_from_slice(&(self.kem_ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&self.kem_ciphertext);
            buf.extend_from_slice(&self.ephemeral_tag);
            buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&self.ciphertext);
            buf.extend_from_slice(&self.mac);
            return sha3_256(&buf);
        }
        let mut buf = Vec::with_capacity(
            ENC_NOTE_SINGLE_DOMAIN.len()
                + 4
                + self.kem_ciphertext.len()
                + 4
                + 4
                + self.ciphertext.len()
                + 32,
        );
        buf.extend_from_slice(ENC_NOTE_SINGLE_DOMAIN);
        buf.extend_from_slice(&(self.kem_ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.kem_ciphertext);
        buf.extend_from_slice(&self.ephemeral_tag);
        buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&self.mac);
        sha3_256(&buf)
    }

    /// Protocol V17+ (`PQ-010`) canonical binary digest over a single encrypted note envelope.
    ///
    /// Unconditionally absorbs `self.kem_alg` (including `0x00`, `0x01`, `0x02`) under
    /// `b"fort:enc-note:v3:"`, eliminating the pre-V17 `kem_alg < 0x02` collision gap.
    pub fn canonical_hash_v2(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            ENC_NOTE_SINGLE_DOMAIN_V3.len()
                + 1
                + 4
                + self.kem_ciphertext.len()
                + 4
                + 4
                + self.ciphertext.len()
                + 32,
        );
        buf.extend_from_slice(ENC_NOTE_SINGLE_DOMAIN_V3);
        buf.push(self.kem_alg);
        buf.extend_from_slice(&(self.kem_ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.kem_ciphertext);
        buf.extend_from_slice(&self.ephemeral_tag);
        buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&self.mac);
        sha3_256(&buf)
    }

    /// Protocol-version-aware canonical note envelope digest (`G2.5`, `PQ-010`):
    /// preserves `canonical_hash()` for `protocol_version < 17` and uses `canonical_hash_v2()`
    /// for `protocol_version >= 17`.
    pub fn canonical_hash_for_protocol(&self, protocol_version: u32) -> [u8; 32] {
        if protocol_version >= 17 {
            self.canonical_hash_v2()
        } else {
            self.canonical_hash()
        }
    }

    /// Attempts to decrypt this note using `(viewing_key, spend_pk)` and verify it matches `expected_commitment`.
    pub fn try_open(
        &self,
        viewing_key: &KemKeypair,
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        if self.validate_canonical_wire_sizes_for_alg(viewing_key.alg).is_err() {
            return None;
        }
        let shared_secret = Zeroizing::new(viewing_key.decapsulate(&self.kem_ciphertext).ok()?);
        self.try_open_with_shared_secret(viewing_key.alg, &shared_secret, spend_pk, expected_commitment)
    }

    /// High-throughput decryption using a pre-expanded `ExpandedKemDecapsulator` (`[P-05]`).
    pub fn try_open_with_decapsulator(
        &self,
        decapsulator: &ExpandedKemDecapsulator,
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        let alg = decapsulator.alg();
        if self.validate_canonical_wire_sizes_for_alg(alg).is_err() {
            return None;
        }
        let shared_secret = Zeroizing::new(decapsulator.decapsulate(&self.kem_ciphertext).ok()?);
        self.try_open_with_shared_secret(alg, &shared_secret, spend_pk, expected_commitment)
    }

    fn try_open_with_shared_secret(
        &self,
        alg: KemAlg,
        shared_secret: &[u8; 32],
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        if self.kem_alg != alg.to_byte() || self.ciphertext.len() != FIXED_NOTE_PLAINTEXT_LEN {
            return None;
        }
        let keystream = match alg {
            KemAlg::MlKem1024 => {
                let tag_ok = derive_ephemeral_tag_v3(self.kem_alg, shared_secret, &self.kem_ciphertext)
                    .ct_eq(&self.ephemeral_tag);
                let mac_ok = compute_note_mac_v3(
                    self.kem_alg,
                    shared_secret,
                    &self.kem_ciphertext,
                    &self.ciphertext,
                )
                .ct_eq(&self.mac);
                if !bool::from(tag_ok & mac_ok) {
                    return None;
                }
                derive_keystream_v3(
                    self.kem_alg,
                    shared_secret,
                    &self.kem_ciphertext,
                    FIXED_NOTE_PLAINTEXT_LEN,
                )
            }
            KemAlg::MlKem768 => {
                let tag_ok = derive_ephemeral_tag(shared_secret).ct_eq(&self.ephemeral_tag);
                let mac_ok = compute_note_mac(shared_secret, &self.kem_ciphertext, &self.ciphertext)
                    .ct_eq(&self.mac);
                if !bool::from(tag_ok & mac_ok) {
                    return None;
                }
                derive_keystream(shared_secret, FIXED_NOTE_PLAINTEXT_LEN)
            }
        };
        let plaintext = Zeroizing::new(
            self.ciphertext
                .iter()
                .zip(keystream.iter())
                .map(|(c, k)| c ^ k)
                .collect::<Vec<u8>>(),
        );

        let value = u128::from_le_bytes(plaintext[0..16].try_into().ok()?);
        let asset_id: [u8; 32] = plaintext[16..48].try_into().ok()?;
        let blinding: [u8; 32] = plaintext[48..80].try_into().ok()?;
        let memo = plaintext[80..144].to_vec();

        let stealth_pk_hash =
            try_koala_derive_stealth_pk_hash_bytes(spend_pk, shared_secret, &blinding).ok()?;
        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo,
            shared_secret: *shared_secret,
        };
        if bool::from(note.commitment().ct_eq(expected_commitment)) {
            Some(note)
        } else {
            None
        }
    }
}

/// Depth-20 Poseidon2 Merkle authentication path for a note commitment in the global note tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteMerklePath {
    pub leaf_index: u64,
    /// Sibling hashes from leaf level upward (`is_right_sibling`, `sibling_hash`).
    #[serde(with = "crate::hex_serde::merkle_siblings")]
    pub siblings: Vec<(bool, [u8; 32])>,
}

impl NoteMerklePath {
    /// Recomputes the algebraic KoalaBear/Poseidon2 Merkle root from `leaf_commitment` and this path.
    pub fn compute_root(&self, leaf_commitment: &[u8; 32]) -> [u8; 32] {
        let mut cur = *leaf_commitment;
        for (sibling_is_right, sibling) in &self.siblings {
            cur = if *sibling_is_right {
                merkle_hash_bytes32(&cur, sibling)
            } else {
                merkle_hash_bytes32(sibling, &cur)
            };
        }
        cur
    }
}

/// Private witness for spending an owned note inside `StarkShieldedEngine` (never leaves the user's device!).
#[derive(Debug, Clone)]
pub struct SpendWitness {
    pub note: ShieldedNote,
    pub merkle_path: NoteMerklePath,
    /// `true` for real notes proven against `anchor_root`; `false` for zero-value dummy padding slots.
    pub active: bool,
}

impl SpendWitness {
    pub fn real(note: ShieldedNote, merkle_path: NoteMerklePath) -> Self {
        Self {
            note,
            merkle_path,
            active: true,
        }
    }
}

/// Computes a canonical SHA3-256 digest committing to all `EncryptedNote` payloads in a transaction.
pub fn hash_encrypted_notes(notes: &[EncryptedNote]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(ENC_NOTES_HASH_DOMAIN.len() + 4 + notes.len() * 32);
    buf.extend_from_slice(ENC_NOTES_HASH_DOMAIN);
    buf.extend_from_slice(&(notes.len() as u32).to_le_bytes());
    for n in notes {
        buf.extend_from_slice(&n.canonical_hash());
    }
    sha3_256(&buf)
}

/// Computes a protocol-version-aware SHA3-256 digest over `EncryptedNote` payloads (`PQ-010`, `G2.5`):
/// preserves `hash_encrypted_notes` for `protocol_version < 17`, and absorbs `canonical_hash_v2()`
/// under `ENC_NOTES_HASH_DOMAIN_V2` for `protocol_version >= 17`.
pub fn hash_encrypted_notes_for_protocol(notes: &[EncryptedNote], protocol_version: u32) -> [u8; 32] {
    if protocol_version < 17 {
        return hash_encrypted_notes(notes);
    }
    let mut buf = Vec::with_capacity(ENC_NOTES_HASH_DOMAIN_V2.len() + 4 + notes.len() * 32);
    buf.extend_from_slice(ENC_NOTES_HASH_DOMAIN_V2);
    buf.extend_from_slice(&(notes.len() as u32).to_le_bytes());
    for n in notes {
        buf.extend_from_slice(&n.canonical_hash_v2());
    }
    sha3_256(&buf)
}

/// Public inputs bound into every shielded transaction STARK proof (zero unauthenticated fields!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPublicInputs {
    pub chain_id: u64,
    /// Genesis block hash for cross-fork replay protection.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub genesis_hash: [u8; 32],
    /// Historical `note_root` against which all spent inputs are proven.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub anchor_root: [u8; 32],
    /// Exactly 2 unlinkable Poseidon2-16 nullifiers preventing double spends & arity fingerprinting.
    #[serde(with = "crate::hex_serde::vec_bytes32")]
    pub nullifiers: Vec<[u8; 32]>,
    /// Exactly 2 newly created shielded note commitments.
    #[serde(with = "crate::hex_serde::vec_bytes32")]
    pub output_commitments: Vec<[u8; 32]>,
    /// Canonical SHA3-256 commitment to all `EncryptedNote` envelopes (prevents note corruption malleability).
    #[serde(with = "crate::hex_serde::bytes32")]
    pub encrypted_notes_hash: [u8; 32],
    /// Hiding Poseidon2-16 commitment to any shielded FORT value attached to a contract invocation.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub attached_value_commitment: [u8; 32],
    /// Optional value explicitly disclosed to a contract (otherwise `None`).
    pub disclosed_value: Option<u128>,
    /// Explicit FIP-115 Mode B hidden-amount deposit flag proven in `FortV05KoalaAir` (`[CRIT-2]`).
    #[serde(default)]
    pub has_mode_b_deposit: bool,
    /// Network transaction fee (strictly `u128` integer math).
    pub fee: u128,
    /// Transaction execution gas limit bound into proof digest.
    pub gas_limit: u64,
    /// Transaction gas price bound into proof digest.
    pub gas_price: u128,
    /// Canonical SHA3-256 digest of declared `(read_set, write_set)` access lists.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub access_list_hash: [u8; 32],
    /// STARK-proven anonymous 32-byte caller tag derived from `spend_key`.
    #[serde(with = "crate::hex_serde::bytes32")]
    pub caller_tag: [u8; 32],
    /// Target contract address (all-zero for pure shielded FORT transfers).
    pub target_contract: Address,
    /// Optional anonymous deployment salt bound into proof digest.
    #[serde(with = "crate::hex_serde::opt_bytes32")]
    pub deploy_salt: Option<[u8; 32]>,
    /// SHA3-256 hash of contract call payload (all-zero for pure transfers).
    #[serde(with = "crate::hex_serde::bytes32")]
    pub payload_hash: [u8; 32],
}

impl ShieldedPublicInputs {
    /// Computes canonical binary SHA3-256 digest of ALL public inputs bound into the STARK Fiat-Shamir coin.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(420);
        buf.extend_from_slice(PROOF_CHALLENGE_DOMAIN);
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&self.genesis_hash);
        buf.extend_from_slice(&self.anchor_root);
        buf.extend_from_slice(&(self.nullifiers.len() as u32).to_le_bytes());
        for nf in &self.nullifiers {
            buf.extend_from_slice(nf);
        }
        buf.extend_from_slice(&(self.output_commitments.len() as u32).to_le_bytes());
        for cm in &self.output_commitments {
            buf.extend_from_slice(cm);
        }
        buf.extend_from_slice(&self.encrypted_notes_hash);
        buf.extend_from_slice(&self.attached_value_commitment);
        match self.disclosed_value {
            Some(v) => {
                buf.push(1);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.push(if self.has_mode_b_deposit { 1 } else { 0 });
        buf.extend_from_slice(&self.fee.to_le_bytes());
        buf.extend_from_slice(&self.gas_limit.to_le_bytes());
        buf.extend_from_slice(&self.gas_price.to_le_bytes());
        buf.extend_from_slice(&self.access_list_hash);
        buf.extend_from_slice(&self.caller_tag);
        buf.extend_from_slice(self.target_contract.as_bytes());
        match self.deploy_salt {
            Some(salt) => {
                buf.push(1);
                buf.extend_from_slice(&salt);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.payload_hash);
        sha3_256(&buf)
    }

    /// Validates all `ZK-001` & `MONETARY-005` structural invariants required before admitting
    /// a transaction into a Protocol V14+ `SealedBatch` or verifying a batch-covered block tx
    /// under current Protocol V17 defaults (`PQ-010` `canonical_hash_v2`). Use
    /// [`validate_sealed_batch_tx_invariants_for_protocol`] when targeting `< V17` epochs.
    pub fn validate_sealed_batch_tx_invariants(
        &self,
        encrypted_notes: &[EncryptedNote],
        pq_fuel: &PqFuelSchedule,
    ) -> Result<()> {
        self.validate_sealed_batch_tx_invariants_for_protocol(encrypted_notes, pq_fuel, 17)
    }

    /// Protocol-version-aware `SealedBatch` transaction structural invariant checker (`PQ-006`, `PQ-010`).
    pub fn validate_sealed_batch_tx_invariants_for_protocol(
        &self,
        encrypted_notes: &[EncryptedNote],
        pq_fuel: &PqFuelSchedule,
        protocol_version: u32,
    ) -> Result<()> {
        validate_sealed_batch_tx_fields_for_protocol(
            &self.nullifiers,
            &self.output_commitments,
            encrypted_notes,
            self.fee,
            self.gas_limit,
            self.disclosed_value,
            self.has_mode_b_deposit,
            pq_fuel,
            protocol_version,
        )?;
        let expected_enc_hash = hash_encrypted_notes_for_protocol(encrypted_notes, protocol_version);
        ensure!(
            self.encrypted_notes_hash == expected_enc_hash,
            "ZK-001/PQ-010: SealedBatch tx encrypted_notes_hash mismatch"
        );
        Ok(())
    }

    /// Converts these transaction public inputs into strictly canonical `fort-zk` v0.5.0 KoalaBear STARK inputs.
    pub fn to_koala_inputs(&self) -> Result<KoalaPublic> {
        if self.nullifiers.len() != CANONICAL_SHIELDED_INPUTS {
            bail!(
                "shielded STARK requires exactly {} nullifiers, got {}",
                CANONICAL_SHIELDED_INPUTS,
                self.nullifiers.len()
            );
        }
        if self.output_commitments.len() != CANONICAL_MIN_OUTPUTS {
            bail!(
                "shielded STARK requires exactly {} output commitments, got {}",
                CANONICAL_MIN_OUTPUTS,
                self.output_commitments.len()
            );
        }
        Ok(KoalaPublic {
            anchor_root: bytes32_to_koala_strict(&self.anchor_root).map_err(|e| anyhow!(e))?,
            nf0: bytes32_to_koala_strict(&self.nullifiers[0]).map_err(|e| anyhow!(e))?,
            nf1: bytes32_to_koala_strict(&self.nullifiers[1]).map_err(|e| anyhow!(e))?,
            out_cm0: bytes32_to_koala_strict(&self.output_commitments[0]).map_err(|e| anyhow!(e))?,
            out_cm1: bytes32_to_koala_strict(&self.output_commitments[1]).map_err(|e| anyhow!(e))?,
            val_cm: bytes32_to_koala_strict(&self.attached_value_commitment)
                .map_err(|e| anyhow!(e))?,
            caller_tag: bytes32_to_koala_strict(&self.caller_tag).map_err(|e| anyhow!(e))?,
            asset_id: koala_asset_id_to_digest(&NATIVE_FORT_ASSET_ID),
            target_contract: koala_target_contract_to_digest(self.target_contract.as_bytes()),
            fee_limbs: u128_to_limbs5(self.fee),
            has_disclosed_value: if self.disclosed_value.is_some() {
                fort_zk::koala::u128_to_limbs5(1)[0]
            } else {
                fort_zk::koala::u128_to_limbs5(0)[0]
            },
            disclosed_limbs: u128_to_limbs5(self.disclosed_value.unwrap_or(0)),
            pub_inputs_digest: bytes32_to_koala_hashed(&self.digest()),
            has_mode_b_deposit: if self.has_mode_b_deposit {
                fort_zk::koala::u128_to_limbs5(1)[0]
            } else {
                fort_zk::koala::u128_to_limbs5(0)[0]
            },
        })
    }
}

/// Post-quantum Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK shielded transaction proof (`version == 3`).
///
/// Cryptographically proves without revealing addresses, balances, amounts, or note positions:
/// - Depth-20 Poseidon2-16 Merkle membership in `anchor_root`
/// - Knowledge of `spend_key` deriving `spend_pk`, `stealth_pk_hash`, `note_commitment`, and `nullifier`
/// - 128-bit boolean range decomposition of all 5 private values (zero wrap-around / inflation)
/// - Exact integer conservation `in0 + in1 == out0 + out1 + fee + attached_value`
/// - Unforgeable ownership of the anonymous `caller_tag`
/// - Fiat-Shamir binding to ALL `ShieldedPublicInputs` fields
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedProof {
    pub version: u8,
    /// Canonical `FTKOAL01` Plonky3 FRI STARK proof bytes (~77 KB, `v0.8.7` hardened: `83.0`-bit proven
    /// Johnson LDR / `97.8`-bit conjectured single-proof soundness under `p3-security`, zero trusted setup).
    #[serde(with = "crate::hex_serde::bytes")]
    pub stark_proof: Vec<u8>,
}

/// Pluggable verifier trait for shielded transaction proofs.
pub trait ShieldedProofVerifier: Send + Sync {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool;
}

/// Production Post-Quantum Plonky3 FRI ZK-STARK Shielded Proof Engine (`v0.8.7`).
///
/// Zero trusted setup, `p3-security`-gated FRI soundness (`83.0`-bit proven Johnson LDR /
/// `97.8`-bit conjectured on recursive leaves; `89.6`-bit proven / `113.7`-bit conjectured on
/// outer BLAKE3 batch seals; `96.6–98.3`-bit proven / `113.1–116.0`-bit conjectured on standalone
/// L2/custody/SDR STARKs) over KoalaBear (`p = 2^31 - 2^24 + 1`), Poseidon2-16 algebraic hashing,
/// `HidingFriPcs` + `MerkleTreeHidingMmcs` ZK blinding.
#[derive(Debug, Default, Clone, Copy)]
pub struct StarkShieldedEngine;

impl StarkShieldedEngine {
    /// Generates a real post-quantum Plonky3 FRI ZK-STARK proof from private spend & output witnesses.
    ///
    /// - `spends`: must contain exactly 2 `SpendWitness` entries (use `wallet.dummy_spend()` to pad 1-input sends).
    /// - `outputs`: must contain exactly 2 `ShieldedNote` entries (use `EncryptedNote::seal_decoy()` to pad 1-output sends).
    /// - `tag_salt`: `None` for persistent contract-scoped anonymous `caller_tag`, or `Some(salt)` for ephemeral tag.
    pub fn prove(
        wallet: &ShieldedWallet,
        spends: &[SpendWitness],
        outputs: &[ShieldedNote],
        attached_value: u128,
        attached_value_blinding: &[u8; 32],
        tag_salt: Option<[u8; 32]>,
        public_inputs: &ShieldedPublicInputs,
    ) -> Result<ShieldedProof> {
        Self::prove_for_protocol(
            wallet,
            spends,
            outputs,
            attached_value,
            attached_value_blinding,
            tag_salt,
            public_inputs,
            17,
        )
    }

    /// Protocol-version-aware KoalaBear FRI ZK-STARK leaf prover (`G2.1`: `< 17` uses `q = 52`, `>= 17` uses `q = 54`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_for_protocol(
        wallet: &ShieldedWallet,
        spends: &[SpendWitness],
        outputs: &[ShieldedNote],
        attached_value: u128,
        attached_value_blinding: &[u8; 32],
        tag_salt: Option<[u8; 32]>,
        public_inputs: &ShieldedPublicInputs,
        protocol_version: u32,
    ) -> Result<ShieldedProof> {
        if spends.len() != CANONICAL_SHIELDED_INPUTS {
            bail!(
                "StarkShieldedEngine requires exactly {} spend witnesses (pad 1-in with wallet.dummy_spend())",
                CANONICAL_SHIELDED_INPUTS
            );
        }
        if outputs.len() != CANONICAL_MIN_OUTPUTS {
            bail!(
                "StarkShieldedEngine requires exactly {} output notes (pad 1-out with EncryptedNote::seal_decoy())",
                CANONICAL_MIN_OUTPUTS
            );
        }
        validate_shielded_tx_commitments(
            &public_inputs.nullifiers,
            &public_inputs.output_commitments,
        )?;
        let koala_pub = public_inputs.to_koala_inputs()?;
        let sk_digest = bytes32_to_koala_hashed(&wallet.spend_key);

        let convert_spend = |sw: &SpendWitness| -> Result<KoalaSpendInput> {
            if !sw.active && sw.note.value != 0 {
                bail!(
                    "inactive spend witness must have value 0, got {}",
                    sw.note.value
                );
            }
            if sw.merkle_path.siblings.len() != SHIELDED_TREE_DEPTH {
                bail!(
                    "expected depth-{} Merkle path, got {}",
                    SHIELDED_TREE_DEPTH,
                    sw.merkle_path.siblings.len()
                );
            }
            let zero_d: KoalaDigest = [u128_to_limbs5(0)[0]; 8];
            let mut merkle_siblings: [(bool, KoalaDigest); SHIELDED_TREE_DEPTH] =
                [(false, zero_d); SHIELDED_TREE_DEPTH];
            for (i, (sibling_is_right, sib_bytes)) in sw.merkle_path.siblings.iter().enumerate() {
                // `NoteMerklePath` stores `sibling_is_right`; `FortV05KoalaAir` uses `dir = !sibling_is_right`
                // (`false` => current node on left, `true` => current node on right).
                merkle_siblings[i] = (
                    !*sibling_is_right,
                    bytes32_to_koala_strict(sib_bytes).map_err(|e| anyhow!(e))?,
                );
            }
            Ok(KoalaSpendInput {
                active: sw.active,
                value: sw.note.value,
                tweak: koala_derive_stealth_tweak(&sw.note.shared_secret, &sw.note.blinding),
                blinding: bytes32_to_koala_hashed(&sw.note.blinding),
                merkle_siblings,
            })
        };

        let convert_out = |note: &ShieldedNote| -> Result<KoalaOutputNote> {
            Ok(KoalaOutputNote {
                owner_pk: bytes32_to_koala_strict(&note.stealth_pk_hash)
                    .map_err(|e| anyhow!(e))?,
                value: note.value,
                blinding: bytes32_to_koala_hashed(&note.blinding),
            })
        };

        let witness = KoalaWitness {
            spend_key: sk_digest,
            inputs: [convert_spend(&spends[0])?, convert_spend(&spends[1])?],
            outputs: [convert_out(&outputs[0])?, convert_out(&outputs[1])?],
            fee: public_inputs.fee,
            attached_value,
            attached_blinding: bytes32_to_koala_hashed(attached_value_blinding),
            tag_salt: koala_tag_salt_to_digest(tag_salt.as_ref()),
        };

        let zk_seed = Zeroizing::new(random_bytes::<32>()?);
        let stark_proof =
            prove_koala_shielded_leaf_for_protocol(&witness, &koala_pub, *zk_seed, protocol_version)
                .map_err(|e| anyhow!("KoalaBear STARK prove: {e}"))?;
        Ok(ShieldedProof {
            version: SHIELDED_STARK_PROOF_VERSION,
            stark_proof,
        })
    }

    /// Generates a real 256-row blinded KoalaBear FRI STARK (`version: 4`, `FIP-103` Mode B0)
    /// proving unforgeable `caller_tag` ownership for a zero-note gas-sponsored contract call.
    pub fn prove_caller_tag(
        wallet: &ShieldedWallet,
        tag_salt: Option<[u8; 32]>,
        public_inputs: &ShieldedPublicInputs,
    ) -> Result<ShieldedProof> {
        Self::prove_caller_tag_for_protocol(wallet, tag_salt, public_inputs, 17)
    }

    /// Protocol-version-aware Mode B0 `caller_tag` prover (`G2.1`).
    pub fn prove_caller_tag_for_protocol(
        wallet: &ShieldedWallet,
        tag_salt: Option<[u8; 32]>,
        public_inputs: &ShieldedPublicInputs,
        protocol_version: u32,
    ) -> Result<ShieldedProof> {
        if !public_inputs.nullifiers.is_empty() || !public_inputs.output_commitments.is_empty() {
            bail!("Mode B0 caller_tag proof requires zero nullifiers and zero output commitments");
        }
        if public_inputs.fee != 0 {
            bail!("Mode B0 caller_tag proof requires user fee == 0");
        }
        if public_inputs.disclosed_value.is_some()
            || public_inputs.has_mode_b_deposit
            || public_inputs.attached_value_commitment != [0u8; 32]
        {
            bail!("Mode B0 caller_tag proof cannot attach native value");
        }
        if public_inputs.target_contract == Address::ZERO || public_inputs.deploy_salt.is_some() {
            bail!("Mode B0 caller_tag proof requires an existing non-zero target_contract");
        }
        if public_inputs.caller_tag == [0u8; 32] {
            bail!("Mode B0 caller_tag proof requires non-zero caller_tag");
        }
        let sk_digest = bytes32_to_koala_hashed(&wallet.spend_key);
        let salt_digest = koala_tag_salt_to_digest(tag_salt.as_ref());
        let target_digest = koala_target_contract_to_digest(public_inputs.target_contract.as_bytes());
        let caller_digest =
            bytes32_to_koala_strict(&public_inputs.caller_tag).map_err(|e| anyhow!(e))?;
        let pub_digest = bytes32_to_koala_hashed(&public_inputs.digest());
        let zk_seed = Zeroizing::new(random_bytes::<32>()?);
        let stark_proof = prove_koala_caller_tag_auth_for_protocol(
            sk_digest,
            salt_digest,
            target_digest,
            caller_digest,
            pub_digest,
            *zk_seed,
            protocol_version,
        )
        .map_err(|e| anyhow!("KoalaBear Mode B0 caller_tag prove: {e}"))?;
        Ok(ShieldedProof {
            version: SHIELDED_CALLER_TAG_PROOF_VERSION,
            stark_proof,
        })
    }

    /// Cold-verifies a `FIP-103` Mode B0 zero-note authenticated `caller_tag` proof (`version: 4`).
    pub fn verify_caller_tag(
        &self,
        public_inputs: &ShieldedPublicInputs,
        proof: &ShieldedProof,
    ) -> bool {
        self.verify_caller_tag_for_protocol(public_inputs, proof, 17)
    }

    /// Protocol-version-aware Mode B0 `caller_tag` verifier (`G2.1`: `< 17` enforces `q = 52`, `>= 17` enforces `q = 54`).
    pub fn verify_caller_tag_for_protocol(
        &self,
        public_inputs: &ShieldedPublicInputs,
        proof: &ShieldedProof,
        protocol_version: u32,
    ) -> bool {
        if proof.version != SHIELDED_CALLER_TAG_PROOF_VERSION {
            return false;
        }
        if !public_inputs.nullifiers.is_empty()
            || !public_inputs.output_commitments.is_empty()
            || public_inputs.fee != 0
            || public_inputs.disclosed_value.is_some()
            || public_inputs.has_mode_b_deposit
            || public_inputs.attached_value_commitment != [0u8; 32]
            || public_inputs.target_contract == Address::ZERO
            || public_inputs.deploy_salt.is_some()
            || public_inputs.caller_tag == [0u8; 32]
        {
            return false;
        }
        let Ok(caller_digest) = bytes32_to_koala_strict(&public_inputs.caller_tag) else {
            return false;
        };
        let target_digest = koala_target_contract_to_digest(public_inputs.target_contract.as_bytes());
        let pub_digest = bytes32_to_koala_hashed(&public_inputs.digest());
        verify_koala_caller_tag_auth_for_protocol(
            &proof.stark_proof,
            target_digest,
            caller_digest,
            pub_digest,
            protocol_version,
        )
        .is_ok()
    }

    /// Protocol-version-aware shielded STARK leaf verifier (`G2.1`: `< 17` enforces `q = 52`, `>= 17` enforces `q = 54`).
    pub fn verify_for_protocol(
        &self,
        public_inputs: &ShieldedPublicInputs,
        proof: &ShieldedProof,
        protocol_version: u32,
    ) -> bool {
        if proof.version != SHIELDED_STARK_PROOF_VERSION {
            return false;
        }
        if public_inputs.nullifiers.len() != CANONICAL_SHIELDED_INPUTS
            || public_inputs.output_commitments.len() != CANONICAL_MIN_OUTPUTS
        {
            return false;
        }
        // Reject duplicate nullifiers AND duplicate output commitments within the same transaction (`MONETARY-005`).
        if validate_shielded_tx_commitments(
            &public_inputs.nullifiers,
            &public_inputs.output_commitments,
        )
        .is_err()
        {
            return false;
        }
        let Ok(koala_pub) = public_inputs.to_koala_inputs() else {
            return false;
        };
        verify_koala_shielded_leaf_for_protocol(&proof.stark_proof, &koala_pub, protocol_version)
            .is_ok()
    }
}

impl ShieldedProofVerifier for StarkShieldedEngine {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool {
        self.verify_for_protocol(public_inputs, proof, 17)
    }
}

// ===========================================================================
// v0.8.7 Remediation Helpers (ZK-001, ZK-005, PQ-005, PRIVACY-002/007, MONETARY-005/014)
// ===========================================================================

/// Rejects duplicate output commitments within a transaction (`MONETARY-005`).
pub fn validate_unique_output_commitments(output_commitments: &[[u8; 32]]) -> Result<()> {
    let mut seen = HashSet::with_capacity(output_commitments.len());
    for (idx, cm) in output_commitments.iter().enumerate() {
        ensure!(
            seen.insert(*cm),
            "MONETARY-005: duplicate output commitment at index {idx}"
        );
    }
    Ok(())
}

/// Validates uniqueness of both nullifiers and output commitments within a shielded transaction (`MONETARY-005`).
pub fn validate_shielded_tx_commitments(
    nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
) -> Result<()> {
    let mut seen_nf = HashSet::with_capacity(nullifiers.len());
    for (idx, nf) in nullifiers.iter().enumerate() {
        ensure!(
            seen_nf.insert(*nf),
            "duplicate nullifier at index {idx}"
        );
    }
    validate_unique_output_commitments(output_commitments)
}

/// Standalone `ZK-001` & `MONETARY-005` structural invariant checker for Protocol V14+
/// `SealedBatch` admission and consensus block-seal verification (accepts canonical wire sizes for
/// any valid `KemAlg`; use [`validate_sealed_batch_tx_fields_for_protocol`] when `protocol_version`
/// is known so the `FIP-118` §3 single-KEM-per-epoch check is also enforced).
#[allow(clippy::too_many_arguments)]
pub fn validate_sealed_batch_tx_fields(
    nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
    encrypted_notes: &[EncryptedNote],
    fee: u128,
    gas_limit: u64,
    disclosed_value: Option<u128>,
    has_mode_b_deposit: bool,
    pq_fuel: &PqFuelSchedule,
) -> Result<()> {
    validate_sealed_batch_tx_fields_inner(
        nullifiers,
        output_commitments,
        encrypted_notes,
        fee,
        gas_limit,
        disclosed_value,
        has_mode_b_deposit,
        pq_fuel,
        None,
    )
}

/// Protocol-version-aware `ZK-001`, `MONETARY-005`, & `PQ-006` structural invariant checker for
/// `SealedBatch` admission and consensus block-seal verification.
#[allow(clippy::too_many_arguments)]
pub fn validate_sealed_batch_tx_fields_for_protocol(
    nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
    encrypted_notes: &[EncryptedNote],
    fee: u128,
    gas_limit: u64,
    disclosed_value: Option<u128>,
    has_mode_b_deposit: bool,
    pq_fuel: &PqFuelSchedule,
    protocol_version: u32,
) -> Result<()> {
    validate_sealed_batch_tx_fields_inner(
        nullifiers,
        output_commitments,
        encrypted_notes,
        fee,
        gas_limit,
        disclosed_value,
        has_mode_b_deposit,
        pq_fuel,
        Some(protocol_version),
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_sealed_batch_tx_fields_inner(
    nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
    encrypted_notes: &[EncryptedNote],
    fee: u128,
    gas_limit: u64,
    disclosed_value: Option<u128>,
    has_mode_b_deposit: bool,
    pq_fuel: &PqFuelSchedule,
    protocol_version: Option<u32>,
) -> Result<()> {
    ensure!(
        nullifiers.len() == CANONICAL_SHIELDED_INPUTS,
        "ZK-001: SealedBatch tx requires exactly {CANONICAL_SHIELDED_INPUTS} nullifiers, got {}",
        nullifiers.len()
    );
    ensure!(
        output_commitments.len() == CANONICAL_MIN_OUTPUTS,
        "ZK-001: SealedBatch tx requires exactly {CANONICAL_MIN_OUTPUTS} output commitments, got {}",
        output_commitments.len()
    );
    validate_shielded_tx_commitments(nullifiers, output_commitments)?;
    ensure!(
        output_commitments.len() == encrypted_notes.len(),
        "ZK-001: SealedBatch tx output_commitments.len() ({}) != encrypted_notes.len() ({})",
        output_commitments.len(),
        encrypted_notes.len()
    );
    for (i, enc) in encrypted_notes.iter().enumerate() {
        let res = match protocol_version {
            Some(pv) => enc.validate_canonical_wire_sizes_for_protocol(pv),
            None => KemAlg::from_byte(enc.kem_alg)
                .and_then(|alg| enc.validate_canonical_wire_sizes_for_alg(alg)),
        };
        res.map_err(|e| anyhow!("ZK-001: SealedBatch tx encrypted_notes[{i}] invalid: {e}"))?;
    }
    ensure!(fee > 0, "ZK-001: SealedBatch tx must carry fee > 0");
    ensure!(
        gas_limit > pq_fuel.shielded_proof_verify,
        "ZK-001: SealedBatch tx gas_limit ({gas_limit}) must strictly exceed shielded_proof_verify ({})",
        pq_fuel.shielded_proof_verify
    );
    ensure!(
        disclosed_value.unwrap_or(0) == 0 && !has_mode_b_deposit,
        "ZK-001: SealedBatch tx cannot carry FIP-115 disclosed_value > 0 or has_mode_b_deposit"
    );
    Ok(())
}

/// Validates canonical KoalaBear limbs and exact `EncryptedNote` wire sizes on a `ProposerTipNote`
/// (`MONETARY-014`), rejecting oversized tip-note bloat and non-canonical KoalaBear commitments.
pub fn validate_proposer_tip_note(
    tip_spend_pk: &[u8; 32],
    tip_commitment: &[u8; 32],
    encrypted_note: &EncryptedNote,
) -> Result<()> {
    validate_proposer_tip_note_for_protocol(
        tip_spend_pk,
        tip_commitment,
        encrypted_note,
        16,
    )
}

/// Protocol-version-aware `ProposerTipNote` validator (`MONETARY-014`, `PQ-006`).
pub fn validate_proposer_tip_note_for_protocol(
    tip_spend_pk: &[u8; 32],
    tip_commitment: &[u8; 32],
    encrypted_note: &EncryptedNote,
    protocol_version: u32,
) -> Result<()> {
    let _ = bytes32_to_koala_strict(tip_spend_pk)
        .map_err(|e| anyhow!("MONETARY-014: non-canonical ProposerTipNote spend_pk: {e}"))?;
    let _ = bytes32_to_koala_strict(tip_commitment)
        .map_err(|e| anyhow!("MONETARY-014: non-canonical ProposerTipNote commitment: {e}"))?;
    ensure!(
        *tip_commitment != [0u8; 32],
        "MONETARY-014: ProposerTipNote commitment cannot be all-zero"
    );
    encrypted_note
        .validate_canonical_wire_sizes_for_protocol(protocol_version)
        .map_err(|e| anyhow!("MONETARY-014: invalid ProposerTipNote encrypted_note: {e}"))?;
    Ok(())
}

/// Rejects using a raw recipient `spend_pk` directly as `stealth_pk_hash` (`PQ-005`), which would
/// mint an unspendable note (permanently burning funds because `FortV05KoalaAir` requires
/// `stealth_pk_hash = P2Sponge(DOM_STEALTH_PK, spend_pk, tweak)`).
pub fn validate_stealth_pk_hash_distinct_from_spend_pk(
    stealth_pk_hash: &[u8; 32],
    recipient_spend_pk: &[u8; 32],
) -> Result<()> {
    let _ = bytes32_to_koala_strict(stealth_pk_hash)
        .map_err(|e| anyhow!("PQ-005: non-canonical stealth_pk_hash: {e}"))?;
    ensure!(
        stealth_pk_hash != recipient_spend_pk,
        "PQ-005: raw spend_pk MUST NOT be used directly as stealth_pk_hash (funds would be permanently unspendable)"
    );
    Ok(())
}

/// Parses a canonical FIP-118 `forts3:` (`ML-KEM-1024`) shielded payment address and seals a
/// fresh CSPRNG-randomized, wallet-discoverable, spendable stealth note (`FIP-118`, `PRIVACY-002`, `PQ-005`).
pub fn seal_spendable_forts3_note(
    forts3_address: &str,
    value: u128,
    asset_id: [u8; 32],
    memo: &[u8],
) -> Result<(ShieldedNote, EncryptedNote)> {
    let recipient = ShieldedPaymentAddress::from_forts3(forts3_address)?;
    let (note, enc) = EncryptedNote::seal(&recipient, value, asset_id, memo)?;
    validate_stealth_pk_hash_distinct_from_spend_pk(&note.stealth_pk_hash, &recipient.spend_pk)?;
    Ok((note, enc))
}

/// Parses a canonical FIP-118 `forts3:` (`ML-KEM-1024`) payout address and deterministically seals
/// a spendable consensus reward note (`FIP-118`, `PRIVACY-002`).
pub fn seal_spendable_forts3_reward_note(
    forts3_address: &str,
    value: u128,
    reward_context: &[u8],
) -> Result<(ShieldedNote, EncryptedNote)> {
    ensure!(
        !reward_context.is_empty(),
        "PRIVACY-002: reward_context must not be empty"
    );
    let recipient = ShieldedPaymentAddress::from_forts3(forts3_address)?;
    let mut kem_in = Vec::with_capacity(32 + reward_context.len() + 1 + 32 + recipient.viewing_ek.len());
    kem_in.extend_from_slice(b"fort:reward:kem:v3:");
    kem_in.push(recipient.kem_alg.to_byte());
    kem_in.extend_from_slice(reward_context);
    kem_in.extend_from_slice(&recipient.spend_pk);
    kem_in.extend_from_slice(&recipient.viewing_ek);
    let kem_seed = sha3_256(&kem_in);

    let mut blind_in = Vec::with_capacity(32 + reward_context.len() + 33);
    blind_in.extend_from_slice(b"fort:reward:blind:v3:");
    blind_in.push(recipient.kem_alg.to_byte());
    blind_in.extend_from_slice(reward_context);
    blind_in.extend_from_slice(&recipient.spend_pk);
    let blinding = sha3_256(&blind_in);

    let (note, enc) = EncryptedNote::seal_deterministic(
        &recipient,
        value,
        NATIVE_FORT_ASSET_ID,
        b"fort:reward:v3",
        &kem_seed,
        blinding,
    )?;
    validate_stealth_pk_hash_distinct_from_spend_pk(&note.stealth_pk_hash, &recipient.spend_pk)?;
    Ok((note, enc))
}

/// Strictly parses a `forts3:` shielded payment address on Protocol V16 (`FIP-118`) and seals a note.
/// Legacy `forts2:` addresses are rejected to enforce the single-KEM-per-epoch anonymity-set rule.
pub fn seal_spendable_forts2_note(
    address: &str,
    value: u128,
    asset_id: [u8; 32],
    memo: &[u8],
) -> Result<(ShieldedNote, EncryptedNote)> {
    seal_spendable_forts3_note(address, value, asset_id, memo)
}

/// Strictly parses a `forts3:` shielded payout address on Protocol V16 (`FIP-118`) and seals a reward note.
pub fn seal_spendable_forts2_reward_note(
    address: &str,
    value: u128,
    reward_context: &[u8],
) -> Result<(ShieldedNote, EncryptedNote)> {
    seal_spendable_forts3_reward_note(address, value, reward_context)
}

/// Uniformly randomly permutes a 2-element pair `[a, b]` using the OS CSPRNG (`PRIVACY-007`),
/// eliminating deterministic `[recipient, change]` slot fingerprinting.
pub fn randomize_output_pair<T>(a: T, b: T) -> Result<([T; 2], bool)> {
    let coin = random_bytes::<1>()?[0] & 1 == 1;
    if coin {
        Ok(([b, a], true))
    } else {
        Ok(([a, b], false))
    }
}

/// Uniformly randomly permutes a pair of `(ShieldedNote, EncryptedNote)` outputs (`PRIVACY-007`),
/// keeping note commitments and encrypted note envelopes in lockstep order.
pub fn randomize_shielded_outputs(
    out_a: (ShieldedNote, EncryptedNote),
    out_b: (ShieldedNote, EncryptedNote),
) -> Result<([ShieldedNote; 2], [EncryptedNote; 2], bool)> {
    let ([(n0, e0), (n1, e1)], swapped) = randomize_output_pair(out_a, out_b)?;
    Ok(([n0, n1], [e0, e1], swapped))
}

/// Randomly permutes a 2-input `SpendWitness` pair when BOTH inputs are active (`PRIVACY-007`).
///
/// Preserves `FortV05KoalaAir`'s invariant that `inputs[0].active == true`: when only one input is
/// active, places the active input at slot 0 and the dummy input at slot 1.
pub fn randomize_spend_inputs(
    in_a: SpendWitness,
    in_b: SpendWitness,
) -> Result<([SpendWitness; 2], bool)> {
    match (in_a.active, in_b.active) {
        (true, true) => randomize_output_pair(in_a, in_b),
        (true, false) => Ok(([in_a, in_b], false)),
        (false, true) => Ok(([in_b, in_a], true)),
        (false, false) => bail!("at least one SpendWitness must be active"),
    }
}

/// Computes the `ZK-005` v2 FIP-115 Mode B `CustodyTransformAir` (`FTCSTY01`) context hash
/// binding `(chain_id, genesis_hash)` under `b"fort:fip115:modeb:ctx:v2:"`, preventing
/// cross-chain and cross-fork custody proof replay!
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v2(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &Address,
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], &EncryptedNote)],
    burn_amount: u128,
) -> Result<[u8; 32]> {
    let raw_envelopes: Vec<([u8; 32], &[u8], [u8; 4], [u8; 32], &[u8])> = out_user_notes
        .iter()
        .map(|(cm, enc)| {
            (
                *cm,
                enc.kem_ciphertext.as_slice(),
                enc.ephemeral_tag,
                enc.mac,
                enc.ciphertext.as_slice(),
            )
        })
        .collect();
    compute_custody_transform_context_hash_v2_raw(
        chain_id,
        genesis_hash,
        contract.as_bytes(),
        in_cms,
        consume_attached,
        out_val_cms,
        &raw_envelopes,
        burn_amount,
    )
    .map_err(|e| anyhow!(e))
}

/// Computes the `PQ-010` V17+ `v3` FIP-115 Mode B `CustodyTransformAir` (`FTCSTY01`) context hash
/// unconditionally absorbing `enc.kem_alg` alongside `(chain_id, genesis_hash, ...)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_custody_transform_context_hash_v3(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    contract: &Address,
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], &EncryptedNote)],
    burn_amount: u128,
) -> Result<[u8; 32]> {
    let raw_envelopes: Vec<([u8; 32], u8, &[u8], [u8; 4], [u8; 32], &[u8])> = out_user_notes
        .iter()
        .map(|(cm, enc)| {
            (
                *cm,
                enc.kem_alg,
                enc.kem_ciphertext.as_slice(),
                enc.ephemeral_tag,
                enc.mac,
                enc.ciphertext.as_slice(),
            )
        })
        .collect();
    compute_custody_transform_context_hash_v3_raw(
        chain_id,
        genesis_hash,
        contract.as_bytes(),
        in_cms,
        consume_attached,
        out_val_cms,
        &raw_envelopes,
        burn_amount,
    )
    .map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod v087_remediation_tests {
    use super::*;

    #[test]
    fn pq010_and_privacy008_kdf_domain_separation_and_alias_keys() {
        let master = [0x42u8; 32];
        let w_v1 = ShieldedWallet::from_master_seed(&master).unwrap();
        let w_v2 = ShieldedWallet::from_master_seed_v2(&master).unwrap();
        let w_faucet =
            ShieldedWallet::from_master_seed_domain_separated(&master, b"faucet:testnet").unwrap();

        // v2 and context-separated wallets are distinct from legacy v1 and from each other.
        assert_ne!(w_v1.spend_key, w_v2.spend_key);
        assert_ne!(w_v2.spend_key, w_faucet.spend_key);
        assert_ne!(w_v2.identity_key.pubkey, w_faucet.identity_key.pubkey);
        assert_ne!(
            w_v2.viewing_key.encapsulation_key,
            w_faucet.viewing_key.encapsulation_key
        );

        // Zero master seed / empty domain rejected.
        assert!(ShieldedWallet::from_master_seed_v2(&[0u8; 32]).is_err());
        assert!(ShieldedWallet::from_master_seed_domain_separated(&master, b"").is_err());

        // PRIVACY-008: Two FRC-135 alias registrations derive distinct unlinkable ownerPk keys.
        let alias_a = w_v2.derive_alias_identity_key(b"alice.fort").unwrap();
        let alias_b = w_v2.derive_alias_identity_key(b"treasury.fort").unwrap();
        assert_ne!(alias_a.pubkey, alias_b.pubkey);
        assert_ne!(alias_a.pubkey, w_v2.identity_key.pubkey);
        assert!(w_v2.derive_alias_identity_key(b"").is_err());
    }

    #[test]
    fn pq009_encrypted_note_v2_binds_chain_id_and_note_commitment() {
        let bob = ShieldedWallet::generate().unwrap();
        let bob_addr = bob.payment_address();
        let (note_v2, enc_v2) =
            EncryptedNote::seal_v2(&bob_addr, 4134, 1_234_567, NATIVE_FORT_ASSET_ID, b"v2-aead")
                .unwrap();
        let (note_v1, enc_v1) =
            EncryptedNote::seal(&bob_addr, 765_432, NATIVE_FORT_ASSET_ID, b"v1-aead").unwrap();
        enc_v2.validate_canonical_wire_sizes().unwrap();
        let cm_v2 = note_v2.commitment();
        let cm_v1 = note_v1.commitment();

        // Direct try_open_v2 + ShieldedWallet + NoteScanner compat methods discover BOTH v2 & v1!
        assert_eq!(
            enc_v2.try_open_v2(&bob.viewing_key, &bob.spend_pk(), 4134, &cm_v2),
            Some(note_v2.clone())
        );
        assert_eq!(bob.try_open_note_v2(&cm_v2, &enc_v2, 4134), Some(note_v2.clone()));
        assert_eq!(bob.try_open_note_compat(&cm_v2, &enc_v2, 4134), Some(note_v2.clone()));
        assert_eq!(bob.try_open_note_compat(&cm_v1, &enc_v1, 4134), Some(note_v1.clone()));

        let scanner = bob.scanner().unwrap();
        assert_eq!(
            scanner.try_open_note_v2(&cm_v2, &enc_v2, 4134),
            Some(note_v2.clone())
        );
        assert_eq!(
            scanner.try_open_note_compat(&cm_v2, &enc_v2, 4134),
            Some(note_v2.clone())
        );
        assert_eq!(
            scanner.try_open_note_compat(&cm_v1, &enc_v1, 4134),
            Some(note_v1.clone())
        );
        let batch_found =
            scanner.scan_notes_parallel_compat(&[(cm_v1, enc_v1.clone()), (cm_v2, enc_v2.clone())], 4134);
        assert_eq!(batch_found, vec![(0, note_v1), (1, note_v2.clone())]);

        // Wrong chain_id MUST fail for v2 (both wallet and scanner)!
        assert!(enc_v2
            .try_open_v2(&bob.viewing_key, &bob.spend_pk(), 4314, &cm_v2)
            .is_none());
        assert!(bob.try_open_note_v2(&cm_v2, &enc_v2, 4314).is_none());
        assert!(bob.try_open_note_compat(&cm_v2, &enc_v2, 4314).is_none());
        assert!(scanner.try_open_note_compat(&cm_v2, &enc_v2, 4314).is_none());

        // Tampered commitment MUST fail!
        let mut bad_cm = cm_v2;
        bad_cm[0] ^= 1;
        assert!(enc_v2
            .try_open_v2(&bob.viewing_key, &bob.spend_pk(), 4134, &bad_cm)
            .is_none());

        // ShieldedNote Debug formatting MUST redact blinding and shared_secret!
        let dbg_str = format!("{note_v2:?}");
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains(&hex::encode(note_v2.blinding)));
        assert!(!dbg_str.contains(&hex::encode(note_v2.shared_secret)));
    }

    #[test]
    fn privacy002_and_pq005_spendable_forts3_reward_notes_are_discoverable_and_reject_downgrade() {
        let prover = ShieldedWallet::generate().unwrap();
        let forts3 = prover.payment_address().to_forts3().unwrap();

        // Spendable reward note for ProofNetwork settlement is discoverable by wallet!
        let (note, enc) =
            seal_spendable_forts3_reward_note(&forts3, 5_000_000_000, b"epoch:42:pillar:prover")
                .unwrap();
        assert_eq!(enc.kem_alg, KEM_ALG_ML_KEM_1024);
        assert_eq!(enc.kem_ciphertext.len(), ML_KEM_1024_CIPHERTEXT_LEN);
        assert_ne!(note.stealth_pk_hash, prover.spend_pk());
        let opened = prover
            .try_open_note(&note.commitment(), &enc)
            .expect("wallet MUST discover and open ProofNetwork reward note");
        assert_eq!(opened, note);

        // FIP-118: tampering kem_alg header byte (0x02 -> 0x01) MUST invalidate wire validation,
        // canonical_hash, AND decryption (zero downgrade or cross-KEM reinterpretation)!
        let mut downgraded = enc.clone();
        downgraded.kem_alg = crate::KEM_ALG_ML_KEM_768;
        assert!(downgraded.validate_canonical_wire_sizes().is_err());
        assert_ne!(downgraded.canonical_hash(), enc.canonical_hash());
        assert!(prover.try_open_note(&note.commitment(), &downgraded).is_none());

        // CSPRNG spendable forts3 note is also discoverable!
        let (n2, e2) =
            seal_spendable_forts3_note(&forts3, 999, NATIVE_FORT_ASSET_ID, b"hello").unwrap();
        assert_eq!(prover.try_open_note(&n2.commitment(), &e2), Some(n2));

        // PQ-005: Raw spend_pk as stealth_pk_hash MUST be rejected!
        assert!(validate_stealth_pk_hash_distinct_from_spend_pk(
            &prover.spend_pk(),
            &prover.spend_pk()
        )
        .is_err());
    }

    #[test]
    fn privacy007_output_ordering_is_statistically_randomized_and_input_ordering_preserves_slot0() {
        let bob = ShieldedWallet::generate().unwrap();
        let mut swapped_count = 0usize;
        for _ in 0..100 {
            let (_, swapped) = randomize_output_pair(0u8, 1u8).unwrap();
            if swapped {
                swapped_count += 1;
            }
        }
        // Probability of observing < 20 or > 80 swaps in 100 fair coin flips is < 10^-9.
        assert!(
            (20..=80).contains(&swapped_count),
            "PRIVACY-007: expected uniform output randomization, got {swapped_count}/100 swaps"
        );

        let (dummy, _) = bob.dummy_spend().unwrap();
        let mut real = dummy.clone();
        real.active = true;
        // Single active input MUST always land at slot 0.
        let ([s0, s1], _) = randomize_spend_inputs(dummy.clone(), real.clone()).unwrap();
        assert!(s0.active && !s1.active);
        // Two inactive inputs MUST fail closed.
        assert!(randomize_spend_inputs(dummy.clone(), dummy).is_err());
    }

    #[test]
    fn zk001_monetary005_monetary014_sealed_batch_and_tip_note_invariants() {
        let bob = ShieldedWallet::generate().unwrap();
        let bob_addr = bob.payment_address();
        let (n0, e0) = EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, b"a").unwrap();
        let (n1, e1) = EncryptedNote::seal(&bob_addr, 200, NATIVE_FORT_ASSET_ID, b"b").unwrap();
        let encs = [e0.clone(), e1.clone()];
        let fuel = PqFuelSchedule::default();

        let pub_in = ShieldedPublicInputs {
            chain_id: 4314,
            genesis_hash: [0x11; 32],
            anchor_root: [0x22; 32],
            nullifiers: vec![[0x33; 32], [0x44; 32]],
            output_commitments: vec![n0.commitment(), n1.commitment()],
            encrypted_notes_hash: hash_encrypted_notes_for_protocol(&encs, 17),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 100_000_000_000,
            gas_limit: fuel.shielded_proof_verify + 1,
            gas_price: 100,
            access_list_hash: [0u8; 32],
            caller_tag: [0u8; 32],
            target_contract: Address::ZERO,
            deploy_salt: None,
            payload_hash: [0u8; 32],
        };
        pub_in
            .validate_sealed_batch_tx_invariants(&encs, &fuel)
            .unwrap();

        // ZK-001 (a): empty encrypted_notes MUST be rejected!
        assert!(pub_in.validate_sealed_batch_tx_invariants(&[], &fuel).is_err());

        // ZK-001 (b): gas_limit <= shielded_proof_verify MUST be rejected!
        let mut low_gas = pub_in.clone();
        low_gas.gas_limit = fuel.shielded_proof_verify;
        assert!(low_gas.validate_sealed_batch_tx_invariants(&encs, &fuel).is_err());

        // ZK-001 (c): disclosed_value > 0 or has_mode_b_deposit MUST be rejected!
        let mut disc = pub_in.clone();
        disc.disclosed_value = Some(1);
        assert!(disc.validate_sealed_batch_tx_invariants(&encs, &fuel).is_err());
        let mut mode_b = pub_in.clone();
        mode_b.has_mode_b_deposit = true;
        assert!(mode_b.validate_sealed_batch_tx_invariants(&encs, &fuel).is_err());

        // MONETARY-005: duplicate output commitments MUST be rejected!
        let mut dup_cm = pub_in.clone();
        dup_cm.output_commitments = vec![n0.commitment(), n0.commitment()];
        assert!(dup_cm.validate_sealed_batch_tx_invariants(&encs, &fuel).is_err());
        assert!(validate_unique_output_commitments(&dup_cm.output_commitments).is_err());

        // MONETARY-014: ProposerTipNote canonicality & exact wire size checks.
        validate_proposer_tip_note(&bob_addr.spend_pk, &n0.commitment(), &e0).unwrap();
        let mut bloated = e0.clone();
        bloated.ciphertext.push(0xAA);
        assert!(validate_proposer_tip_note(&bob_addr.spend_pk, &n0.commitment(), &bloated).is_err());
        let mut non_koala = bob_addr.spend_pk;
        non_koala[0..4].copy_from_slice(&fort_zk::koala::KOALABEAR_MODULUS.to_le_bytes());
        assert!(validate_proposer_tip_note(&non_koala, &n0.commitment(), &e0).is_err());

        // ZK-005: Mode B v2 context hash distinguishes chain_id and genesis_hash.
        let c1 = compute_custody_transform_context_hash_v2(
            4080,
            &[0x11; 32],
            &Address([0xAA; 32]),
            &[[0x01; 32]],
            false,
            &[],
            &[(n0.commitment(), &e0)],
            0,
        )
        .unwrap();
        let c2 = compute_custody_transform_context_hash_v2(
            4081,
            &[0x11; 32],
            &Address([0xAA; 32]),
            &[[0x01; 32]],
            false,
            &[],
            &[(n0.commitment(), &e0)],
            0,
        )
        .unwrap();
        let c3 = compute_custody_transform_context_hash_v2(
            4080,
            &[0x22; 32],
            &Address([0xAA; 32]),
            &[[0x01; 32]],
            false,
            &[],
            &[(n0.commitment(), &e0)],
            0,
        )
        .unwrap();
        assert_ne!(c1, c2);
        assert_ne!(c1, c3);
    }

    #[test]
    fn pq010_canonical_hash_v2_kem_seed_separation_and_mode_b_v3_context() {
        let bob = ShieldedWallet::generate().unwrap();
        let bob_addr = bob.payment_address();
        let (n0, e0) = EncryptedNote::seal(&bob_addr, 100, NATIVE_FORT_ASSET_ID, b"pq010").unwrap();

        // 1. Pre-V17 canonical_hash() preserved for compatibility, while V17 canonical_hash_v2()
        //    distinguishes kem_alg = 0x00, 0x01, 0x02 unconditionally!
        let mut e_00 = e0.clone();
        e_00.kem_alg = 0x00;
        let mut e_01 = e0.clone();
        e_01.kem_alg = 0x01;
        assert_eq!(
            e_00.canonical_hash(),
            e_01.canonical_hash(),
            "legacy canonical_hash preserved for < V17 replay"
        );
        assert_ne!(
            e_00.canonical_hash_v2(),
            e_01.canonical_hash_v2(),
            "PQ-010: canonical_hash_v2 MUST distinguish kem_alg 0x00 vs 0x01"
        );
        assert_ne!(e_01.canonical_hash_v2(), e0.canonical_hash_v2());
        assert_eq!(e_00.canonical_hash_for_protocol(16), e_00.canonical_hash());
        assert_eq!(e_00.canonical_hash_for_protocol(17), e_00.canonical_hash_v2());

        // 2. from_master_seed_with_kem produces distinct (d, z) viewing key seeds across KEMs.
        let master = [0x42u8; 32];
        let w768 = ShieldedWallet::from_master_seed_with_kem(&master, KemAlg::MlKem768).unwrap();
        let w1024 = ShieldedWallet::from_master_seed_with_kem(&master, KemAlg::MlKem1024).unwrap();
        assert_ne!(w768.viewing_key.seed, w1024.viewing_key.seed);
        assert_ne!(
            w768.viewing_key.encapsulation_key,
            w1024.viewing_key.encapsulation_key
        );

        // 3. Mode B v3 context hash directly distinguishes kem_alg even at equal ciphertext length.
        let v3_a = compute_custody_transform_context_hash_v3(
            4314,
            &[0x11; 32],
            &Address([0xAA; 32]),
            &[[0x01; 32]],
            false,
            &[],
            &[(n0.commitment(), &e0)],
            0,
        )
        .unwrap();
        let v3_b = compute_custody_transform_context_hash_v3(
            4314,
            &[0x11; 32],
            &Address([0xAA; 32]),
            &[[0x01; 32]],
            false,
            &[],
            &[(n0.commitment(), &e_01)],
            0,
        )
        .unwrap();
        assert_ne!(v3_a, v3_b);

        // 4. Protocol-aware SealedBatch validation accepts MlKem768 on V14 and rejects on V16+.
        let w768_addr = w768.payment_address();
        let (n768, e768) =
            EncryptedNote::seal(&w768_addr, 50, NATIVE_FORT_ASSET_ID, b"v14").unwrap();
        let (n768b, e768b) =
            EncryptedNote::seal(&w768_addr, 60, NATIVE_FORT_ASSET_ID, b"v14b").unwrap();
        let fuel = PqFuelSchedule::default();
        assert!(validate_sealed_batch_tx_fields_for_protocol(
            &[[0x11; 32], [0x22; 32]],
            &[n768.commitment(), n768b.commitment()],
            &[e768.clone(), e768b.clone()],
            100_000,
            fuel.shielded_proof_verify + 1,
            None,
            false,
            &fuel,
            14,
        )
        .is_ok());
        assert!(validate_sealed_batch_tx_fields_for_protocol(
            &[[0x11; 32], [0x22; 32]],
            &[n768.commitment(), n768b.commitment()],
            &[e768, e768b],
            100_000,
            fuel.shielded_proof_verify + 1,
            None,
            false,
            &fuel,
            16,
        )
        .is_err());

        // 5. V17 validate_sealed_batch_tx_invariants_for_protocol enforces canonical_hash_v2.
        let (n1, e1) = EncryptedNote::seal(&bob_addr, 200, NATIVE_FORT_ASSET_ID, b"pq010b").unwrap();
        let v17_encs = [e0.clone(), e1.clone()];
        let pub_v17 = ShieldedPublicInputs {
            chain_id: 4314,
            genesis_hash: [0x11; 32],
            anchor_root: [0x22; 32],
            nullifiers: vec![[0x33; 32], [0x44; 32]],
            output_commitments: vec![n0.commitment(), n1.commitment()],
            encrypted_notes_hash: hash_encrypted_notes_for_protocol(&v17_encs, 17),
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 100_000,
            gas_limit: fuel.shielded_proof_verify + 1,
            gas_price: 100,
            access_list_hash: [0u8; 32],
            caller_tag: [0u8; 32],
            target_contract: Address::ZERO,
            deploy_salt: None,
            payload_hash: [0u8; 32],
        };
        assert!(pub_v17
            .validate_sealed_batch_tx_invariants_for_protocol(&v17_encs, &fuel, 17)
            .is_ok());
        assert!(pub_v17
            .validate_sealed_batch_tx_invariants_for_protocol(&v17_encs, &fuel, 16)
            .is_err());

        let mut pub_v16_hash = pub_v17.clone();
        pub_v16_hash.encrypted_notes_hash = hash_encrypted_notes_for_protocol(&v17_encs, 16);
        assert!(pub_v16_hash
            .validate_sealed_batch_tx_invariants_for_protocol(&v17_encs, &fuel, 16)
            .is_ok());
        assert!(pub_v16_hash
            .validate_sealed_batch_tx_invariants_for_protocol(&v17_encs, &fuel, 17)
            .is_err());

        // 6. StarkShieldedEngine caller_tag protocol isolation (V16 q=52 vs V17 q=54).
        let tag_salt = [0x91; 32];
        let target = Address([0xDD; 32]);
        let caller_tag = w1024.derive_caller_tag(&target, Some(tag_salt));
        let mut ct_pub = pub_v17.clone();
        ct_pub.nullifiers.clear();
        ct_pub.output_commitments.clear();
        ct_pub.fee = 0;
        ct_pub.target_contract = target;
        ct_pub.caller_tag = caller_tag;
        let engine = StarkShieldedEngine;
        let ct16 =
            StarkShieldedEngine::prove_caller_tag_for_protocol(&w1024, Some(tag_salt), &ct_pub, 16)
                .unwrap();
        assert!(engine.verify_caller_tag_for_protocol(&ct_pub, &ct16, 16));
        assert!(!engine.verify_caller_tag_for_protocol(&ct_pub, &ct16, 17));
        let ct17 =
            StarkShieldedEngine::prove_caller_tag_for_protocol(&w1024, Some(tag_salt), &ct_pub, 17)
                .unwrap();
        assert!(engine.verify_caller_tag_for_protocol(&ct_pub, &ct17, 17));
        assert!(!engine.verify_caller_tag_for_protocol(&ct_pub, &ct17, 16));
    }
}
