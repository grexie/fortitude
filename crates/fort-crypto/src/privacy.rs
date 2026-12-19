//! Post-Quantum Privacy & Unlinkable Shielded Transactions for Fortitude (FORT).
//!
//! Design guarantees:
//! 1. **Private Balances & Amounts:** Funds live in shielded note commitments
//!    `cm = SHA3-256("fort:note:cm:v1:" || value_le || stealth_pk_hash || asset_id || blinding)`.
//! 2. **Zero Recipient Correlation:** Every output uses a fresh ML-KEM-768 encapsulation to derive
//!    a one-time `stealth_pk_hash` and fixed-size encrypted note (`EncryptedNote`). No static
//!    recipient address or static view tag ever appears on-chain; two transactions to the same or
//!    different users are statistically indistinguishable.
//! 3. **Zero Sender Correlation:** Spending publishes only unlinkable nullifiers
//!    `nf = SHA3-256("fort:note:nf:v1:" || spend_key || cm)` against a historical `note_root` anchor
//!    and signs the transaction with a fresh one-time ephemeral ML-DSA-65 key.
//! 4. **Anonymous Contract Calls:** Smart contracts only ever see an anonymous 32-byte `caller_tag`
//!    (fresh per-call or contract-scoped pseudonym) and a hiding `attached_value_commitment` —
//!    never the user's real `fort1...` address or persistent public key.

use crate::address::Address;
use crate::pq::{
    random_bytes, sha3_256, shake256_xof, verify_signature, ExpandedKemDecapsulator, KemKeypair,
    PqKeypair, SigAlg,
};
use anyhow::{anyhow, bail, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::Zeroize;

pub const NATIVE_FORT_ASSET_ID: [u8; 32] = [0u8; 32];
/// Minimum output arity per shielded transaction so 1-recipient sends, 2-recipient sends,
/// and self-transfers have identical shapes and cannot be fingerprinted.
pub const CANONICAL_MIN_OUTPUTS: usize = 2;
/// Fixed plaintext note payload size: value(16) + asset_id(32) + blinding(32) + memo(64) = 144 bytes.
pub const FIXED_NOTE_PLAINTEXT_LEN: usize = 16 + 32 + 32 + 64;

const NOTE_CM_DOMAIN: &[u8] = b"fort:note:cm:v1:";
const NOTE_NF_DOMAIN: &[u8] = b"fort:note:nf:v1:";
const SPEND_PK_DOMAIN: &[u8] = b"fort:spend-pk:v1:";
const STEALTH_PK_DOMAIN: &[u8] = b"fort:stealth:v2:";
const ENC_NOTES_HASH_DOMAIN: &[u8] = b"fort:enc-notes:v1:";
const ETAG_DOMAIN: &[u8] = b"fort:etag:v1:";
const ENC_KEY_DOMAIN: &[u8] = b"fort:enc:v1:";
const MAC_DOMAIN: &[u8] = b"fort:mac:v1:";
const VALUE_CM_DOMAIN: &[u8] = b"fort:valcm:v1:";
const CALLTAG_EPHEMERAL_DOMAIN: &[u8] = b"fort:calltag:ephemeral:v1:";
const CALLTAG_SCOPED_DOMAIN: &[u8] = b"fort:calltag:scoped:v1:";
const PROOF_CHALLENGE_DOMAIN: &[u8] = b"fort:zk:fs:v1:";
const MERKLE_NODE_DOMAIN: &[u8] = b"fort:note-tree:node:v1:";

/// Public payment coordinates for receiving shielded FORT without exposing an on-chain balance.
/// Senders use `(spend_pk, viewing_ek)` to derive a fresh one-time stealth note cryptographically
/// bound to the recipient's spending authority (`spend_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPaymentAddress {
    /// Human-readable Bech32m identifier derived from `(spend_pk || viewing_ek)` (never placed on-chain!).
    pub display_id: Address,
    /// Public spending commitment `SHA3-256("fort:spend-pk:v1:" || spend_key)` bound into stealth notes.
    pub spend_pk: [u8; 32],
    /// ML-KEM-768 encapsulation key used by senders to seal private notes.
    pub viewing_ek: Vec<u8>,
}

/// Computes the public spending commitment from a private 32-byte `spend_key`.
pub fn derive_spend_pk(spend_key: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SPEND_PK_DOMAIN.len() + 32);
    buf.extend_from_slice(SPEND_PK_DOMAIN);
    buf.extend_from_slice(spend_key);
    sha3_256(&buf)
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

    /// Deterministically creates a wallet from a 32-byte master seed (useful for tests/recovery).
    pub fn from_master_seed(master: &[u8; 32]) -> Result<Self> {
        let expanded = shake256_xof(master, 32 + 64 + 32);
        let spend_key: [u8; 32] = expanded[0..32].try_into().unwrap();
        let viewing_key = KemKeypair::from_seed(&expanded[32..96])?;
        let identity_key = PqKeypair::from_seed(SigAlg::MlDsa65, &expanded[96..128])?;
        Ok(Self {
            spend_key,
            viewing_key,
            identity_key,
        })
    }

    pub fn spend_pk(&self) -> [u8; 32] {
        derive_spend_pk(&self.spend_key)
    }

    pub fn payment_address(&self) -> ShieldedPaymentAddress {
        let spend_pk = self.spend_pk();
        let mut combined = Vec::with_capacity(32 + self.viewing_key.encapsulation_key.len());
        combined.extend_from_slice(&spend_pk);
        combined.extend_from_slice(&self.viewing_key.encapsulation_key);
        ShieldedPaymentAddress {
            display_id: Address::from_pubkey(&combined),
            spend_pk,
            viewing_ek: self.viewing_key.encapsulation_key.clone(),
        }
    }

    /// Computes an anonymous 32-byte `caller_tag` for a contract invocation.
    ///
    /// - When `unlinkable_salt` is `Some(salt)` (default): produces a fresh one-time pseudonym
    ///   that cannot be correlated with any other call to this or any other contract.
    /// - When `unlinkable_salt` is `None`: produces a deterministic contract-scoped pseudonym
    ///   that allows stateful per-user storage within `contract_addr` ONLY, while remaining
    ///   100% unlinkable to the user's real address or calls on other contracts.
    pub fn derive_caller_tag(
        &self,
        contract_addr: &Address,
        unlinkable_salt: Option<[u8; 32]>,
    ) -> [u8; 32] {
        match unlinkable_salt {
            Some(salt) => {
                let mut buf = Vec::with_capacity(CALLTAG_EPHEMERAL_DOMAIN.len() + 96);
                buf.extend_from_slice(CALLTAG_EPHEMERAL_DOMAIN);
                buf.extend_from_slice(&self.spend_key);
                buf.extend_from_slice(contract_addr.as_bytes());
                buf.extend_from_slice(&salt);
                sha3_256(&buf)
            }
            None => {
                let mut buf = Vec::with_capacity(CALLTAG_SCOPED_DOMAIN.len() + 64);
                buf.extend_from_slice(CALLTAG_SCOPED_DOMAIN);
                buf.extend_from_slice(&self.spend_key);
                buf.extend_from_slice(contract_addr.as_bytes());
                sha3_256(&buf)
            }
        }
    }

    /// Computes the unlinkable nullifier for a note owned by this wallet.
    pub fn nullifier_for(&self, note: &ShieldedNote) -> [u8; 32] {
        note.nullifier(&self.spend_key)
    }

    /// Attempts to scan and decrypt an on-chain `(commitment, EncryptedNote)` pair.
    /// Returns `Some(ShieldedNote)` iff this wallet is the intended recipient (`spend_pk` + `viewing_key`).
    pub fn try_open_note(
        &self,
        expected_commitment: &[u8; 32],
        encrypted: &EncryptedNote,
    ) -> Option<ShieldedNote> {
        encrypted.try_open(&self.viewing_key, &self.spend_pk(), expected_commitment)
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

    /// Scans a slice of `(commitment, EncryptedNote)` pairs concurrently across all CPU cores,
    /// returning `(index, ShieldedNote)` for every note owned by this wallet.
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
}

/// Plaintext shielded note (only ever visible to sender during creation and recipient after decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedNote {
    /// Amount in smallest indivisible base units (`u128`, integer-only).
    pub value: u128,
    /// Fresh one-time stealth owner hash derived from ML-KEM-768 shared secret (never reused).
    pub stealth_pk_hash: [u8; 32],
    /// Asset identifier (`NATIVE_FORT_ASSET_ID` = all-zero for native `FORT`).
    pub asset_id: [u8; 32],
    /// 32-byte hiding blinding factor.
    pub blinding: [u8; 32],
    /// Fixed 64-byte padded private memo.
    pub memo: Vec<u8>,
}

impl ShieldedNote {
    /// Computes the quantum-resistant hiding & binding SHA3-256 note commitment.
    pub fn commitment(&self) -> [u8; 32] {
        compute_note_commitment(
            self.value,
            &self.stealth_pk_hash,
            &self.asset_id,
            &self.blinding,
        )
    }

    /// Computes the unlinkable nullifier that marks this note spent without revealing `commitment`.
    pub fn nullifier(&self, spend_key: &[u8; 32]) -> [u8; 32] {
        let cm = self.commitment();
        let mut buf = Vec::with_capacity(NOTE_NF_DOMAIN.len() + 64);
        buf.extend_from_slice(NOTE_NF_DOMAIN);
        buf.extend_from_slice(spend_key);
        buf.extend_from_slice(&cm);
        sha3_256(&buf)
    }
}

/// Pure function computing `SHA3-256("fort:note:cm:v1:" || value_le || stealth_pk_hash || asset_id || blinding)`.
pub fn compute_note_commitment(
    value: u128,
    stealth_pk_hash: &[u8; 32],
    asset_id: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(NOTE_CM_DOMAIN.len() + 16 + 32 + 32 + 32);
    buf.extend_from_slice(NOTE_CM_DOMAIN);
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(stealth_pk_hash);
    buf.extend_from_slice(asset_id);
    buf.extend_from_slice(blinding);
    sha3_256(&buf)
}

/// Computes a hiding commitment to an attached contract call value.
pub fn compute_value_commitment(value: u128, blinding: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(VALUE_CM_DOMAIN.len() + 16 + 32);
    buf.extend_from_slice(VALUE_CM_DOMAIN);
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(blinding);
    sha3_256(&buf)
}

fn derive_stealth_pk_hash(
    spend_pk: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(STEALTH_PK_DOMAIN.len() + 96);
    buf.extend_from_slice(STEALTH_PK_DOMAIN);
    buf.extend_from_slice(spend_pk);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(blinding);
    sha3_256(&buf)
}

fn derive_ephemeral_tag(shared_secret: &[u8; 32]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(ETAG_DOMAIN.len() + 32);
    buf.extend_from_slice(ETAG_DOMAIN);
    buf.extend_from_slice(shared_secret);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3]]
}

fn derive_keystream(shared_secret: &[u8; 32], len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ENC_KEY_DOMAIN.len() + 32);
    buf.extend_from_slice(ENC_KEY_DOMAIN);
    buf.extend_from_slice(shared_secret);
    shake256_xof(&buf, len)
}

fn compute_note_mac(shared_secret: &[u8; 32], kem_ct: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(MAC_DOMAIN.len() + 32 + kem_ct.len() + ciphertext.len());
    buf.extend_from_slice(MAC_DOMAIN);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ciphertext);
    sha3_256(&buf)
}

/// Fixed-size, post-quantum encrypted note envelope stored on-chain.
///
/// Contains ZERO recipient address, ZERO static view tag, and ZERO plaintext amount.
/// Every `EncryptedNote` has identical byte length (`1088` + `4` + `144` + `32`), so
/// transactions to different recipients or with different memos cannot be correlated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedNote {
    /// Fresh ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// Per-transaction uniformly random 4-byte tag derived from the fresh shared secret
    /// (changes completely on every encapsulation; never correlates two notes to the same user).
    pub ephemeral_tag: [u8; 4],
    /// Fixed 144-byte SHAKE256-CTR ciphertext of `(value_le || asset_id || blinding || memo_64)`.
    pub ciphertext: Vec<u8>,
    /// 32-byte SHA3-256 authentication tag over `(shared_secret || kem_ciphertext || ciphertext)`.
    pub mac: [u8; 32],
}

impl EncryptedNote {
    /// Seals a new shielded note for `recipient` using a fresh ML-KEM-768 encapsulation
    /// cryptographically bound to `recipient.spend_pk`.
    pub fn seal(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
    ) -> Result<(ShieldedNote, Self)> {
        let (kem_ciphertext, shared_secret) = KemKeypair::encapsulate(&recipient.viewing_ek)?;
        let blinding = random_bytes::<32>()?;
        Ok(Self::seal_with_shared_secret(
            recipient,
            value,
            asset_id,
            memo,
            kem_ciphertext,
            shared_secret,
            blinding,
        ))
    }

    /// Deterministically seals a shielded note from explicit consensus-derived `(kem_seed, blinding)`
    /// using FIPS 203 deterministic ML-KEM-768 encapsulation (`[S-02]`), guaranteeing bit-for-bit
    /// identical `note_commitment`, `encrypted_note`, and `note_root` across all validators & replays.
    pub fn seal_deterministic(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
        kem_seed: &[u8; 32],
        blinding: [u8; 32],
    ) -> Result<(ShieldedNote, Self)> {
        let (kem_ciphertext, shared_secret) =
            KemKeypair::encapsulate_deterministic(&recipient.viewing_ek, kem_seed)?;
        Ok(Self::seal_with_shared_secret(
            recipient,
            value,
            asset_id,
            memo,
            kem_ciphertext,
            shared_secret,
            blinding,
        ))
    }

    fn seal_with_shared_secret(
        recipient: &ShieldedPaymentAddress,
        value: u128,
        asset_id: [u8; 32],
        memo: &[u8],
        kem_ciphertext: Vec<u8>,
        shared_secret: [u8; 32],
        blinding: [u8; 32],
    ) -> (ShieldedNote, Self) {
        let stealth_pk_hash =
            derive_stealth_pk_hash(&recipient.spend_pk, &shared_secret, &blinding);

        let mut padded_memo = [0u8; 64];
        let copy_len = memo.len().min(64);
        padded_memo[..copy_len].copy_from_slice(&memo[..copy_len]);

        let mut plaintext = Vec::with_capacity(FIXED_NOTE_PLAINTEXT_LEN);
        plaintext.extend_from_slice(&value.to_le_bytes());
        plaintext.extend_from_slice(&asset_id);
        plaintext.extend_from_slice(&blinding);
        plaintext.extend_from_slice(&padded_memo);
        debug_assert_eq!(plaintext.len(), FIXED_NOTE_PLAINTEXT_LEN);

        let keystream = derive_keystream(&shared_secret, FIXED_NOTE_PLAINTEXT_LEN);
        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(keystream.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        let ephemeral_tag = derive_ephemeral_tag(&shared_secret);
        let mac = compute_note_mac(&shared_secret, &kem_ciphertext, &ciphertext);

        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo: padded_memo.to_vec(),
        };

        (
            note,
            Self {
                kem_ciphertext,
                ephemeral_tag,
                ciphertext,
                mac,
            },
        )
    }

    /// Creates an indistinguishable zero-value decoy/padding note encrypted to a fresh throwaway
    /// ML-KEM-768 key so transaction output arity never leaks recipient count.
    pub fn seal_decoy() -> Result<(ShieldedNote, Self)> {
        let throwaway = KemKeypair::generate()?;
        let dummy_spend_pk = random_bytes::<32>()?;
        let dummy_addr = ShieldedPaymentAddress {
            display_id: Address::ZERO,
            spend_pk: dummy_spend_pk,
            viewing_ek: throwaway.encapsulation_key.clone(),
        };
        Self::seal(&dummy_addr, 0, NATIVE_FORT_ASSET_ID, &[])
    }

    /// Computes a canonical binary digest over an encrypted note envelope (prevents relayer malleability).
    pub fn canonical_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            ENC_NOTES_HASH_DOMAIN.len() + 4 + self.kem_ciphertext.len() + 4 + 4 + self.ciphertext.len() + 32,
        );
        buf.extend_from_slice(ENC_NOTES_HASH_DOMAIN);
        buf.extend_from_slice(&(self.kem_ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.kem_ciphertext);
        buf.extend_from_slice(&self.ephemeral_tag);
        buf.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&self.mac);
        sha3_256(&buf)
    }

    /// Attempts to decrypt this note using `(viewing_key, spend_pk)` and verify it matches `expected_commitment`.
    pub fn try_open(
        &self,
        viewing_key: &KemKeypair,
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        let shared_secret = viewing_key.decapsulate(&self.kem_ciphertext).ok()?;
        self.try_open_with_shared_secret(&shared_secret, spend_pk, expected_commitment)
    }

    /// High-throughput decryption using a pre-expanded `ExpandedKemDecapsulator` (`[P-05]`).
    pub fn try_open_with_decapsulator(
        &self,
        decapsulator: &ExpandedKemDecapsulator,
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        let shared_secret = decapsulator.decapsulate(&self.kem_ciphertext).ok()?;
        self.try_open_with_shared_secret(&shared_secret, spend_pk, expected_commitment)
    }

    fn try_open_with_shared_secret(
        &self,
        shared_secret: &[u8; 32],
        spend_pk: &[u8; 32],
        expected_commitment: &[u8; 32],
    ) -> Option<ShieldedNote> {
        if self.ciphertext.len() != FIXED_NOTE_PLAINTEXT_LEN {
            return None;
        }
        if derive_ephemeral_tag(shared_secret) != self.ephemeral_tag {
            return None;
        }
        if compute_note_mac(shared_secret, &self.kem_ciphertext, &self.ciphertext) != self.mac {
            return None;
        }

        let keystream = derive_keystream(shared_secret, FIXED_NOTE_PLAINTEXT_LEN);
        let plaintext: Vec<u8> = self
            .ciphertext
            .iter()
            .zip(keystream.iter())
            .map(|(c, k)| c ^ k)
            .collect();

        let value = u128::from_le_bytes(plaintext[0..16].try_into().ok()?);
        let asset_id: [u8; 32] = plaintext[16..48].try_into().ok()?;
        let blinding: [u8; 32] = plaintext[48..80].try_into().ok()?;
        let memo = plaintext[80..144].to_vec();

        let stealth_pk_hash = derive_stealth_pk_hash(spend_pk, shared_secret, &blinding);
        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo,
        };
        if &note.commitment() == expected_commitment {
            Some(note)
        } else {
            None
        }
    }
}

/// Merkle authentication path for a note commitment in the global append-only note tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteMerklePath {
    pub leaf_index: u64,
    /// Sibling hashes from leaf level upward (`is_right_sibling`, `sibling_hash`).
    pub siblings: Vec<(bool, [u8; 32])>,
}

impl NoteMerklePath {
    /// Recomputes the Merkle root from `leaf_commitment` and this path.
    pub fn compute_root(&self, leaf_commitment: &[u8; 32]) -> [u8; 32] {
        let mut cur = *leaf_commitment;
        for (sibling_is_right, sibling) in &self.siblings {
            let mut buf = Vec::with_capacity(MERKLE_NODE_DOMAIN.len() + 64);
            buf.extend_from_slice(MERKLE_NODE_DOMAIN);
            if *sibling_is_right {
                buf.extend_from_slice(&cur);
                buf.extend_from_slice(sibling);
            } else {
                buf.extend_from_slice(sibling);
                buf.extend_from_slice(&cur);
            }
            cur = sha3_256(&buf);
        }
        cur
    }
}

/// Private witness for spending an owned note inside `ShieldedProver` (never leaves the user's device!).
#[derive(Debug, Clone)]
pub struct SpendWitness {
    pub note: ShieldedNote,
    pub merkle_path: NoteMerklePath,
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

/// Public inputs bound into every shielded transaction proof (zero unauthenticated fields!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPublicInputs {
    pub chain_id: u64,
    /// Genesis block hash for cross-fork replay protection.
    pub genesis_hash: [u8; 32],
    /// Historical `note_root` against which all spent inputs are proven.
    pub anchor_root: [u8; 32],
    /// Unlinkable nullifiers preventing double spends.
    pub nullifiers: Vec<[u8; 32]>,
    /// Newly created shielded note commitments (padded to >= `CANONICAL_MIN_OUTPUTS`).
    pub output_commitments: Vec<[u8; 32]>,
    /// Canonical SHA3-256 commitment to all `EncryptedNote` envelopes (prevents note corruption malleability).
    pub encrypted_notes_hash: [u8; 32],
    /// Hiding commitment to any shielded FORT value attached to a contract invocation.
    pub attached_value_commitment: [u8; 32],
    /// Optional value explicitly disclosed to a contract (otherwise `None`).
    pub disclosed_value: Option<u128>,
    /// Network transaction fee (strictly `u128` integer math).
    pub fee: u128,
    /// Transaction execution gas limit bound into proof digest.
    pub gas_limit: u64,
    /// Transaction gas price bound into proof digest.
    pub gas_price: u128,
    /// Canonical SHA3-256 digest of declared `(read_set, write_set)` access lists.
    pub access_list_hash: [u8; 32],
    /// Anonymous 32-byte caller tag (only relevant for contract calls; random for pure transfers).
    pub caller_tag: [u8; 32],
    /// Target contract address (all-zero for pure shielded FORT transfers).
    pub target_contract: Address,
    /// Optional anonymous deployment salt bound into proof digest.
    pub deploy_salt: Option<[u8; 32]>,
    /// SHA3-256 hash of contract call payload (all-zero for pure transfers).
    pub payload_hash: [u8; 32],
}

impl ShieldedPublicInputs {
    /// Computes canonical binary SHA3-256 digest of ALL public inputs for Fiat-Shamir & ephemeral signing.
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
}

/// Post-quantum shielded proof + one-time ephemeral ML-DSA-65 binding signature.
///
/// Proves without revealing user addresses, balances, input positions, or transfer amounts:
/// - Every spent note commitment exists under `anchor_root`
/// - Every nullifier is validly derived from the owner's `spend_key`
/// - Integer value conservation holds: `sum(inputs) == sum(outputs) + attached_value + fee`
/// - Transaction cannot be malleated (bound by fresh one-time ephemeral ML-DSA-65 keypair)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedProof {
    pub version: u8,
    /// Fiat-Shamir commitment to blinded input membership & nullifier derivation.
    pub membership_commitment: [u8; 32],
    /// Fiat-Shamir commitment to integer value conservation & non-negative range decomposition.
    pub conservation_commitment: [u8; 32],
    /// Fiat-Shamir challenge digest `H(public_inputs || membership_cm || conservation_cm || ephemeral_pk)`.
    pub challenge: [u8; 32],
    /// Hash-based response sealing witness consistency against `challenge`.
    pub response_tag: [u8; 32],
    /// Fresh one-time ephemeral ML-DSA-65 public key (NEVER reused across transactions!).
    pub ephemeral_pubkey: Vec<u8>,
    /// Fresh one-time ML-DSA-65 signature over `challenge` binding all public inputs & proof fields.
    pub ephemeral_signature: Vec<u8>,
}

/// Pluggable verifier trait so a full STARK/FRI backend (e.g. Plonky3) can be swapped in
/// without altering transaction wire format, WIT interfaces, or block headers.
pub trait ShieldedProofVerifier: Send + Sync {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool;
}

/// **DEVNET-ONLY** hash-based shielded proof engine (placeholder for Phase 3 Plonky3 FRI STARK).
///
/// # Security Warning (`[C-01]`)
/// `DevnetMockShieldedEngine::verify` verifies structural invariants, canonical Fiat-Shamir
/// public-input binding, and the fresh one-time ephemeral ML-DSA-65 signature, **but does NOT
/// cryptographically verify zero-knowledge Merkle membership, spend-key ownership, or value
/// conservation on the verifier side.** MUST NOT be used on any value-bearing or untrusted network;
/// plug a sound FRI/STARK implementation of [`ShieldedProofVerifier`] before public testnet/mainnet.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevnetMockShieldedEngine;

/// Backward-compatible alias for [`DevnetMockShieldedEngine`] (DEVNET-ONLY; see `[C-01]`).
pub type HashShieldedEngine = DevnetMockShieldedEngine;

impl DevnetMockShieldedEngine {
    /// Generates a post-quantum shielded proof from private spend & output witnesses.
    ///
    /// Enforces exact `u128` value conservation, Merkle anchor membership, and nullifier
    /// derivation before issuing the fresh one-time ephemeral ML-DSA-65 binding signature.
    pub fn prove(
        wallet: &ShieldedWallet,
        spends: &[SpendWitness],
        outputs: &[ShieldedNote],
        attached_value: u128,
        attached_value_blinding: &[u8; 32],
        public_inputs: &ShieldedPublicInputs,
    ) -> Result<ShieldedProof> {
        if spends.is_empty() {
            bail!("shielded transaction requires at least one spent note");
        }
        if outputs.len() < CANONICAL_MIN_OUTPUTS {
            bail!(
                "shielded transaction requires at least {} outputs (pad with decoy notes)",
                CANONICAL_MIN_OUTPUTS
            );
        }
        if spends.len() != public_inputs.nullifiers.len() {
            bail!("spend witness count does not match public nullifiers");
        }
        if outputs.len() != public_inputs.output_commitments.len() {
            bail!("output note count does not match public output commitments");
        }

        // 1. Verify Merkle membership & nullifier derivation for every input note.
        let mut total_in: u128 = 0;
        let mut membership_buf = Vec::with_capacity(64 + spends.len() * 96);
        membership_buf.extend_from_slice(b"fort:zk:mem:v1:");
        membership_buf.extend_from_slice(&public_inputs.anchor_root);

        for (w, expected_nf) in spends.iter().zip(public_inputs.nullifiers.iter()) {
            let cm = w.note.commitment();
            let computed_root = w.merkle_path.compute_root(&cm);
            if computed_root != public_inputs.anchor_root {
                bail!("spend note Merkle path does not match anchor_root");
            }
            let nf = w.note.nullifier(&wallet.spend_key);
            if &nf != expected_nf {
                bail!("spend note nullifier mismatch");
            }
            total_in = total_in
                .checked_add(w.note.value)
                .ok_or_else(|| anyhow!("input value overflow"))?;
            membership_buf.extend_from_slice(&nf);
            membership_buf.extend_from_slice(&w.note.blinding);
        }
        let membership_salt = random_bytes::<32>()?;
        membership_buf.extend_from_slice(&membership_salt);
        let membership_commitment = sha3_256(&membership_buf);

        // 2. Verify output commitments & strict integer value conservation (no negative/overflow).
        let mut total_out: u128 = 0;
        let mut conservation_buf = Vec::with_capacity(96 + outputs.len() * 64);
        conservation_buf.extend_from_slice(b"fort:zk:cons:v1:");
        for (note, expected_cm) in outputs.iter().zip(public_inputs.output_commitments.iter()) {
            let cm = note.commitment();
            if &cm != expected_cm {
                bail!("output note commitment mismatch");
            }
            total_out = total_out
                .checked_add(note.value)
                .ok_or_else(|| anyhow!("output value overflow"))?;
            conservation_buf.extend_from_slice(&cm);
            conservation_buf.extend_from_slice(&note.blinding);
        }

        let expected_val_cm = compute_value_commitment(attached_value, attached_value_blinding);
        if expected_val_cm != public_inputs.attached_value_commitment {
            bail!("attached_value_commitment mismatch");
        }
        if let Some(disclosed) = public_inputs.disclosed_value {
            if disclosed != attached_value {
                bail!("disclosed_value does not match attached_value");
            }
        }

        let total_required = total_out
            .checked_add(attached_value)
            .and_then(|v| v.checked_add(public_inputs.fee))
            .ok_or_else(|| anyhow!("total output + attached_value + fee overflow"))?;
        if total_in != total_required {
            bail!(
                "value conservation failed: inputs ({total_in}) != outputs ({total_out}) + attached ({attached_value}) + fee ({})",
                public_inputs.fee
            );
        }

        let conservation_salt = random_bytes::<32>()?;
        conservation_buf.extend_from_slice(attached_value_blinding);
        conservation_buf.extend_from_slice(&conservation_salt);
        let conservation_commitment = sha3_256(&conservation_buf);

        // 3. Generate a FRESH one-time ephemeral ML-DSA-65 keypair (never reused!).
        let ephemeral_kp = PqKeypair::generate(SigAlg::MlDsa65)?;

        // 4. Compute Fiat-Shamir challenge binding ALL public inputs, commitments & ephemeral pubkey.
        let challenge = Self::compute_challenge(
            public_inputs,
            &membership_commitment,
            &conservation_commitment,
            &ephemeral_kp.pubkey,
        );

        let response_tag = Self::compute_response_tag(
            &challenge,
            &membership_commitment,
            &conservation_commitment,
        );
        let ephemeral_signature = ephemeral_kp.sign(&challenge)?;

        Ok(ShieldedProof {
            version: 1,
            membership_commitment,
            conservation_commitment,
            challenge,
            response_tag,
            ephemeral_pubkey: ephemeral_kp.pubkey.clone(),
            ephemeral_signature,
        })
    }

    fn compute_challenge(
        public_inputs: &ShieldedPublicInputs,
        membership_commitment: &[u8; 32],
        conservation_commitment: &[u8; 32],
        ephemeral_pubkey: &[u8],
    ) -> [u8; 32] {
        let pub_digest = public_inputs.digest();
        let mut buf = Vec::with_capacity(128 + ephemeral_pubkey.len());
        buf.extend_from_slice(b"fort:zk:chal:v1:");
        buf.extend_from_slice(&pub_digest);
        buf.extend_from_slice(membership_commitment);
        buf.extend_from_slice(conservation_commitment);
        buf.extend_from_slice(ephemeral_pubkey);
        sha3_256(&buf)
    }

    fn compute_response_tag(
        challenge: &[u8; 32],
        membership_commitment: &[u8; 32],
        conservation_commitment: &[u8; 32],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"fort:zk:resp:v1:");
        buf.extend_from_slice(challenge);
        buf.extend_from_slice(membership_commitment);
        buf.extend_from_slice(conservation_commitment);
        sha3_256(&buf)
    }
}

impl ShieldedProofVerifier for HashShieldedEngine {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool {
        if proof.version != 1 {
            return false;
        }
        if public_inputs.nullifiers.is_empty()
            || public_inputs.output_commitments.len() < CANONICAL_MIN_OUTPUTS
        {
            return false;
        }
        // Reject duplicate nullifiers within the same transaction.
        let unique_nfs: HashSet<[u8; 32]> = public_inputs.nullifiers.iter().copied().collect();
        if unique_nfs.len() != public_inputs.nullifiers.len() {
            return false;
        }

        let expected_challenge = Self::compute_challenge(
            public_inputs,
            &proof.membership_commitment,
            &proof.conservation_commitment,
            &proof.ephemeral_pubkey,
        );
        if proof.challenge != expected_challenge {
            return false;
        }

        let expected_resp = Self::compute_response_tag(
            &proof.challenge,
            &proof.membership_commitment,
            &proof.conservation_commitment,
        );
        if proof.response_tag != expected_resp {
            return false;
        }

        // Verify the fresh one-time ephemeral ML-DSA-65 binding signature.
        verify_signature(
            SigAlg::MlDsa65,
            &proof.ephemeral_pubkey,
            &proof.challenge,
            &proof.ephemeral_signature,
        )
    }
}
