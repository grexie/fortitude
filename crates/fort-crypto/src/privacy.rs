//! Post-Quantum Privacy & Unlinkable Shielded Transactions for Fortitude (FORT) v0.3.0.
//!
//! Design guarantees (cryptographically enforced by `fort-zk` Winterfell PQ FRI ZK-STARK):
//! 1. **Private Balances & Amounts:** Funds live in shielded Rescue-Prime (`Rp64_256`) note commitments
//!    over the Goldilocks prime field (`p = 2^64 - 2^32 + 1`), verified with 128-bit bit-decomposition
//!    range proofs and exact integer value conservation.
//! 2. **Zero Recipient Correlation:** Every output uses a fresh ML-KEM-768 encapsulation to derive
//!    a one-time `stealth_pk_hash` and fixed-size encrypted note (`EncryptedNote`). No static
//!    recipient address or static view tag ever appears on-chain; two transactions to the same or
//!    different users are statistically indistinguishable.
//! 3. **Zero Sender Correlation:** Spending publishes only 2 unlinkable nullifiers (canonical 2-in/2-out
//!    shape hiding real input arity) against a historical depth-20 `note_root` anchor, proven in
//!    zero knowledge with 536 rows of statistical ZK blinding and zero trusted setup.
//! 4. **Unforgeable Anonymous Contract Calls:** Smart contracts only ever see a STARK-proven 32-byte
//!    `caller_tag` derived from the user's private `spend_key` and a hiding `attached_value_commitment`
//!    — never the user's real `fort1...` address or persistent ML-DSA-65 public key.

use crate::address::Address;
use crate::pq::{
    random_bytes, sha3_256, shake256_xof, ExpandedKemDecapsulator, KemKeypair, PqKeypair, SigAlg,
};
use anyhow::{anyhow, bail, Result};
use fort_zk::{
    asset_id_to_felts, bytes32_to_felts_hashed, bytes32_to_felts_strict,
    compute_note_commitment_bytes, compute_nullifier_bytes, compute_value_commitment_bytes,
    derive_caller_tag_bytes, derive_spend_pk_bytes, derive_stealth_pk_hash_bytes,
    derive_stealth_tweak_felts, empty_subtree_hashes, felts_to_bytes32, merkle_hash_bytes32,
    prove_shielded_stark, tag_salt_to_felts, target_contract_to_felts, u128_to_limbs,
    verify_shielded_stark, Felt4, OutputNoteWitness, ShieldedStarkPublicInputs,
    ShieldedStarkWitness, SpendInputWitness, SHIELDED_TREE_DEPTH,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::Zeroize;

pub const NATIVE_FORT_ASSET_ID: [u8; 32] = [0u8; 32];
/// Canonical fixed shielded arity (`2` inputs / `2` outputs) so 1-in/1-out, 1-in/2-out,
/// and 2-in/2-out sends have identical on-chain shape and cannot be fingerprinted.
pub const CANONICAL_MIN_OUTPUTS: usize = 2;
pub const CANONICAL_SHIELDED_INPUTS: usize = 2;
/// Fixed plaintext note payload size: value(16) + asset_id(32) + blinding(32) + memo(64) = 144 bytes.
pub const FIXED_NOTE_PLAINTEXT_LEN: usize = 16 + 32 + 32 + 64;
/// Shielded proof wire version for Fortitude v0.3.0 Winterfell PQ FRI ZK-STARK.
pub const SHIELDED_STARK_PROOF_VERSION: u8 = 2;

const ENC_NOTES_HASH_DOMAIN: &[u8] = b"fort:enc-notes:v1:";
const ETAG_DOMAIN: &[u8] = b"fort:etag:v1:";
const ENC_KEY_DOMAIN: &[u8] = b"fort:enc:v1:";
const MAC_DOMAIN: &[u8] = b"fort:mac:v1:";
const PROOF_CHALLENGE_DOMAIN: &[u8] = b"fort:zk:fs:v2:";

/// Public payment coordinates for receiving shielded FORT without exposing an on-chain balance.
/// Senders use `(spend_pk, viewing_ek)` to derive a fresh one-time stealth note cryptographically
/// bound to the recipient's spending authority (`spend_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPaymentAddress {
    /// Human-readable Bech32m identifier derived from `(spend_pk || viewing_ek)` (never placed on-chain!).
    pub display_id: Address,
    /// Public spending commitment `Rp64_256(CAP_SPEND_PK, spend_key)` bound into stealth notes.
    pub spend_pk: [u8; 32],
    /// ML-KEM-768 encapsulation key used by senders to seal private notes.
    pub viewing_ek: Vec<u8>,
}

/// Computes the canonical Goldilocks/Rescue-Prime public spending commitment from a 32-byte `spend_key`.
pub fn derive_spend_pk(spend_key: &[u8; 32]) -> [u8; 32] {
    derive_spend_pk_bytes(spend_key)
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

    /// Deterministically creates a wallet from a 32-byte master seed (useful for tests/recovery/faucet).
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

    /// Computes the unlinkable Rescue-Prime nullifier for a note owned by this wallet.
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
        let zeros = empty_subtree_hashes();
        let siblings = (0..SHIELDED_TREE_DEPTH)
            .map(|lvl| (true, felts_to_bytes32(&zeros[lvl])))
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

/// Plaintext shielded note (strictly off-chain private witness: only visible to sender during
/// creation and recipient after ML-KEM-768 decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedNote {
    /// Amount in smallest indivisible base units (`u128`, integer-only).
    pub value: u128,
    /// Fresh one-time Rescue-Prime stealth owner hash derived from `(spend_pk, shared_secret, blinding)`.
    pub stealth_pk_hash: [u8; 32],
    /// Asset identifier (`NATIVE_FORT_ASSET_ID` = all-zero for native `FORT`).
    pub asset_id: [u8; 32],
    /// 32-byte hiding blinding factor.
    pub blinding: [u8; 32],
    /// Fixed 64-byte padded private memo.
    pub memo: Vec<u8>,
    /// Private ML-KEM-768 shared secret (used locally by the recipient's STARK prover to prove
    /// `stealth_pk_hash` ownership; never placed on-chain!).
    #[serde(default)]
    pub shared_secret: [u8; 32],
}

impl ShieldedNote {
    /// Computes the canonical algebraic Rescue-Prime (`Rp64_256`) note commitment.
    pub fn commitment(&self) -> [u8; 32] {
        compute_note_commitment(
            self.value,
            &self.stealth_pk_hash,
            &self.asset_id,
            &self.blinding,
        )
    }

    /// Computes the unlinkable Rescue-Prime nullifier that marks this note spent without revealing `commitment`.
    pub fn nullifier(&self, spend_key: &[u8; 32]) -> [u8; 32] {
        compute_nullifier_bytes(spend_key, &self.commitment())
    }
}

/// Pure function computing canonical Rescue-Prime note commitment over Goldilocks.
pub fn compute_note_commitment(
    value: u128,
    stealth_pk_hash: &[u8; 32],
    asset_id: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    compute_note_commitment_bytes(value, stealth_pk_hash, asset_id, blinding)
}

/// Computes a hiding Rescue-Prime commitment to an attached contract call value.
pub fn compute_value_commitment(value: u128, blinding: &[u8; 32]) -> [u8; 32] {
    compute_value_commitment_bytes(value, blinding)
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
    /// Per-transaction uniformly random 4-byte tag derived from the fresh shared secret.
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
            derive_stealth_pk_hash_bytes(&recipient.spend_pk, &shared_secret, &blinding);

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
            shared_secret,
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
        let dummy_spend_pk = derive_spend_pk(&random_bytes::<32>()?);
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

        let stealth_pk_hash = derive_stealth_pk_hash_bytes(spend_pk, shared_secret, &blinding);
        let note = ShieldedNote {
            value,
            stealth_pk_hash,
            asset_id,
            blinding,
            memo,
            shared_secret: *shared_secret,
        };
        if &note.commitment() == expected_commitment {
            Some(note)
        } else {
            None
        }
    }
}

/// Depth-20 Rescue-Prime Merkle authentication path for a note commitment in the global note tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteMerklePath {
    pub leaf_index: u64,
    /// Sibling hashes from leaf level upward (`is_right_sibling`, `sibling_hash`).
    pub siblings: Vec<(bool, [u8; 32])>,
}

impl NoteMerklePath {
    /// Recomputes the algebraic Rescue-Prime (`Rp64_256`) Merkle root from `leaf_commitment` and this path.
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

/// Public inputs bound into every shielded transaction STARK proof (zero unauthenticated fields!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPublicInputs {
    pub chain_id: u64,
    /// Genesis block hash for cross-fork replay protection.
    pub genesis_hash: [u8; 32],
    /// Historical `note_root` against which all spent inputs are proven.
    pub anchor_root: [u8; 32],
    /// Exactly 2 unlinkable Rescue-Prime nullifiers preventing double spends & arity fingerprinting.
    pub nullifiers: Vec<[u8; 32]>,
    /// Exactly 2 newly created shielded note commitments.
    pub output_commitments: Vec<[u8; 32]>,
    /// Canonical SHA3-256 commitment to all `EncryptedNote` envelopes (prevents note corruption malleability).
    pub encrypted_notes_hash: [u8; 32],
    /// Hiding Rescue-Prime commitment to any shielded FORT value attached to a contract invocation.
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
    /// STARK-proven anonymous 32-byte caller tag derived from `spend_key`.
    pub caller_tag: [u8; 32],
    /// Target contract address (all-zero for pure shielded FORT transfers).
    pub target_contract: Address,
    /// Optional anonymous deployment salt bound into proof digest.
    pub deploy_salt: Option<[u8; 32]>,
    /// SHA3-256 hash of contract call payload (all-zero for pure transfers).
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

    /// Converts these transaction public inputs into strictly canonical `fort-zk` Goldilocks STARK inputs.
    pub fn to_stark_inputs(&self) -> Result<ShieldedStarkPublicInputs> {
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
        Ok(ShieldedStarkPublicInputs {
            anchor_root: bytes32_to_felts_strict(&self.anchor_root).map_err(|e| anyhow!(e))?,
            nullifiers: [
                bytes32_to_felts_strict(&self.nullifiers[0]).map_err(|e| anyhow!(e))?,
                bytes32_to_felts_strict(&self.nullifiers[1]).map_err(|e| anyhow!(e))?,
            ],
            output_commitments: [
                bytes32_to_felts_strict(&self.output_commitments[0]).map_err(|e| anyhow!(e))?,
                bytes32_to_felts_strict(&self.output_commitments[1]).map_err(|e| anyhow!(e))?,
            ],
            attached_value_commitment: bytes32_to_felts_strict(&self.attached_value_commitment)
                .map_err(|e| anyhow!(e))?,
            fee_limbs: u128_to_limbs(self.fee),
            asset_id: asset_id_to_felts(&NATIVE_FORT_ASSET_ID),
            target_contract: target_contract_to_felts(self.target_contract.as_bytes()),
            caller_tag: bytes32_to_felts_strict(&self.caller_tag).map_err(|e| anyhow!(e))?,
            has_disclosed_value: self.disclosed_value.is_some(),
            disclosed_limbs: u128_to_limbs(self.disclosed_value.unwrap_or(0)),
            pub_inputs_digest: bytes32_to_felts_hashed(&self.digest()),
        })
    }
}

/// Post-quantum Winterfell FRI ZK-STARK shielded transaction proof (`version == 2`).
///
/// Cryptographically proves without revealing addresses, balances, amounts, or note positions:
/// - Depth-20 Rescue-Prime Merkle membership in `anchor_root`
/// - Knowledge of `spend_key` deriving `spend_pk`, `stealth_pk_hash`, `note_commitment`, and `nullifier`
/// - 128-bit boolean range decomposition of all 5 private values (zero wrap-around / inflation)
/// - Exact integer conservation `in0 + in1 == out0 + out1 + fee + attached_value`
/// - Unforgeable ownership of the anonymous `caller_tag`
/// - Fiat-Shamir binding to ALL `ShieldedPublicInputs` fields
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedProof {
    pub version: u8,
    /// Canonical Winterfell 0.13 FRI STARK proof bytes (~61 KB, >=100-bit PQ security, zero trusted setup).
    pub stark_proof: Vec<u8>,
}

/// Pluggable verifier trait for shielded transaction proofs.
pub trait ShieldedProofVerifier: Send + Sync {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool;
}

/// Production Post-Quantum Winterfell FRI ZK-STARK Shielded Proof Engine (`v0.3.0`).
///
/// Zero trusted setup, 100+ bit post-quantum FRI security over Goldilocks (`f64`), Rescue-Prime
/// `Rp64_256` algebraic hashing, statistical ZK blinding, ~80 ms prove / ~2 ms verify.
#[derive(Debug, Default, Clone, Copy)]
pub struct StarkShieldedEngine;

impl StarkShieldedEngine {
    fn prepare(
        wallet: &ShieldedWallet,
        spends: &[SpendWitness],
        outputs: &[ShieldedNote],
        attached_value: u128,
        attached_value_blinding: &[u8; 32],
        tag_salt: Option<[u8; 32]>,
        public_inputs: &ShieldedPublicInputs,
    ) -> Result<(ShieldedStarkWitness, ShieldedStarkPublicInputs)> {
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
        let stark_pub = public_inputs.to_stark_inputs()?;
        let sk_felts = bytes32_to_felts_hashed(&wallet.spend_key);

        let convert_spend = |sw: &SpendWitness| -> Result<SpendInputWitness> {
            if sw.merkle_path.siblings.len() != SHIELDED_TREE_DEPTH {
                bail!(
                    "expected depth-{} Merkle path, got {}",
                    SHIELDED_TREE_DEPTH,
                    sw.merkle_path.siblings.len()
                );
            }
            let mut merkle_siblings: [(bool, Felt4); SHIELDED_TREE_DEPTH] =
                [(true, [Default::default(); 4]); SHIELDED_TREE_DEPTH];
            for (i, (is_right, sib_bytes)) in sw.merkle_path.siblings.iter().enumerate() {
                merkle_siblings[i] = (
                    *is_right,
                    bytes32_to_felts_strict(sib_bytes).map_err(|e| anyhow!(e))?,
                );
            }
            Ok(SpendInputWitness {
                active: sw.active,
                spend_key: sk_felts,
                stealth_tweak: derive_stealth_tweak_felts(
                    &sw.note.shared_secret,
                    &sw.note.blinding,
                ),
                value: if sw.active { sw.note.value } else { 0 },
                blinding: bytes32_to_felts_hashed(&sw.note.blinding),
                merkle_siblings,
            })
        };

        let convert_out = |note: &ShieldedNote| -> Result<OutputNoteWitness> {
            Ok(OutputNoteWitness {
                value: note.value,
                stealth_pk_hash: bytes32_to_felts_strict(&note.stealth_pk_hash)
                    .map_err(|e| anyhow!(e))?,
                blinding: bytes32_to_felts_hashed(&note.blinding),
            })
        };

        let witness = ShieldedStarkWitness {
            inputs: [convert_spend(&spends[0])?, convert_spend(&spends[1])?],
            outputs: [convert_out(&outputs[0])?, convert_out(&outputs[1])?],
            attached_value,
            attached_value_blinding: bytes32_to_felts_hashed(attached_value_blinding),
            tag_salt: tag_salt_to_felts(tag_salt.as_ref()),
            zk_blinding_seed: random_bytes::<32>()?,
        };

        Ok((witness, stark_pub))
    }

    /// Generates a real post-quantum Winterfell FRI ZK-STARK proof from private spend & output witnesses.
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
        let (witness, stark_pub) = Self::prepare(
            wallet,
            spends,
            outputs,
            attached_value,
            attached_value_blinding,
            tag_salt,
            public_inputs,
        )?;
        let stark_proof =
            prove_shielded_stark(&witness, &stark_pub).map_err(|e| anyhow!("STARK prove: {e}"))?;
        Ok(ShieldedProof {
            version: SHIELDED_STARK_PROOF_VERSION,
            stark_proof,
        })
    }
}

impl ShieldedProofVerifier for StarkShieldedEngine {
    fn verify(&self, public_inputs: &ShieldedPublicInputs, proof: &ShieldedProof) -> bool {
        if proof.version != SHIELDED_STARK_PROOF_VERSION {
            return false;
        }
        if public_inputs.nullifiers.len() != CANONICAL_SHIELDED_INPUTS
            || public_inputs.output_commitments.len() != CANONICAL_MIN_OUTPUTS
        {
            return false;
        }
        // Reject duplicate nullifiers within the same transaction.
        let unique_nfs: HashSet<[u8; 32]> = public_inputs.nullifiers.iter().copied().collect();
        if unique_nfs.len() != public_inputs.nullifiers.len() {
            return false;
        }
        let Ok(stark_pub) = public_inputs.to_stark_inputs() else {
            return false;
        };
        verify_shielded_stark(&proof.stark_proof, &stark_pub).is_ok()
    }
}

/// Only for the isolated archive budget experiment. Contains private openings.
/// The wallet owns this object locally. It has no serialization implementation.
#[cfg(feature = "archive-lab")]
pub struct LocalPayments {
    witnesses: Vec<ShieldedStarkWitness>,
    inputs: Vec<ShieldedStarkPublicInputs>,
}

#[cfg(feature = "archive-lab")]
impl LocalPayments {
    pub const COUNT: usize = fort_zk::archive_lab::PAYMENTS;
    pub fn empty() -> Self {
        Self {
            witnesses: Vec::new(),
            inputs: Vec::new(),
        }
    }
    pub fn add(
        &mut self,
        wallet: &ShieldedWallet,
        spends: &[SpendWitness],
        outputs: &[ShieldedNote],
        blind: &[u8; 32],
        salt: [u8; 32],
        public: &ShieldedPublicInputs,
    ) -> Result<()> {
        if self.inputs.len() >= Self::COUNT
            || public.chain_id != 4099
            || public.target_contract != Address::ZERO
            || public.disclosed_value.is_some()
        {
            bail!("isolated payments only")
        }
        let (w, x) =
            StarkShieldedEngine::prepare(wallet, spends, outputs, 0, blind, Some(salt), public)?;
        self.inputs.push(x);
        self.witnesses.push(w);
        Ok(())
    }
    pub fn finish(self) -> Result<Vec<u8>> {
        fort_zk::archive_lab::prove(&self.witnesses, &self.inputs).map_err(anyhow::Error::msg)
    }
    pub fn verify(proof: &[u8], public: &[ShieldedPublicInputs]) -> Result<()> {
        if public.len() != Self::COUNT
            || public.iter().any(|x| {
                x.chain_id != 4099
                    || x.genesis_hash != public[0].genesis_hash
                    || x.target_contract != Address::ZERO
                    || x.disclosed_value.is_some()
            })
        {
            bail!("invalid experiment context")
        }
        let inputs = public
            .iter()
            .map(|x| x.to_stark_inputs())
            .collect::<Result<Vec<_>>>()?;
        fort_zk::archive_lab::verify(proof, &inputs).map_err(anyhow::Error::msg)
    }
}
