//! Canonical Rescue-Prime (`Rp64_256`) algebraic primitives over the Goldilocks prime field
//! (`p = 2^64 - 2^32 + 1`) shared identically by the Fortitude STARK AIR, Rust node, and Browser Wasm.

use winterfell::crypto::hashers::Rp64_256;
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::{FieldElement, StarkField};

/// Depth of the global shielded note commitment Merkle tree (`2^20 = 1,048,576` notes).
pub const SHIELDED_TREE_DEPTH: usize = 20;

/// Goldilocks prime modulus `2^64 - 2^32 + 1`.
pub const GOLDILOCKS_MODULUS: u64 = BaseElement::MODULUS;

/// Domain separators placed into Rescue-Prime capacity lane `state[0]`.
pub const CAP_MERKLE_NODE: u64 = 8; // Matches `Rp64_256::merge` exactly!
pub const CAP_SPEND_PK: u64 = 0x101;
pub const CAP_STEALTH_PK: u64 = 0x102;
pub const CAP_NOTE_BODY: u64 = 0x103;
pub const CAP_NOTE_OWNER_BLIND: u64 = 0x104;
pub const CAP_NOTE_COMMITMENT: u64 = 0x105;
pub const CAP_NULLIFIER: u64 = 0x106;
pub const CAP_VALUE_COMMITMENT: u64 = 0x108;
pub const CAP_CALLER_TAG: u64 = 0x109;
pub const CAP_CALLER_TAG_CTX: u64 = 0x10A;

/// 4 Goldilocks elements = canonical 32-byte algebraic digest.
pub type Felt4 = [BaseElement; 4];

/// Converts 4 Goldilocks elements to 32 canonical little-endian bytes.
#[inline]
pub fn felts_to_bytes32(f: &Felt4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, el) in f.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&el.as_int().to_le_bytes());
    }
    out
}

/// Strictly decodes 32 little-endian bytes into 4 canonical Goldilocks elements.
/// Rejects any 64-bit lane `>= GOLDILOCKS_MODULUS` to prevent non-canonical malleability.
#[inline]
pub fn bytes32_to_felts_strict(b: &[u8; 32]) -> Result<Felt4, String> {
    let mut out = [BaseElement::ZERO; 4];
    for i in 0..4 {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&b[i * 8..(i + 1) * 8]);
        let v = u64::from_le_bytes(lane);
        if v >= GOLDILOCKS_MODULUS {
            return Err(format!("non-canonical Goldilocks lane {i}: {v:#x} >= modulus"));
        }
        out[i] = BaseElement::new(v);
    }
    Ok(out)
}

/// Deterministically hashes any arbitrary byte slice into 4 canonical Goldilocks elements
/// via Rescue-Prime (`Rp64_256::hash_elements`, 128-bit post-quantum collision resistance).
///
/// Packs bytes into injective 4-byte little-endian `u32` Goldilocks elements plus length prefix
/// (avoids `Rp64_256::hash`'s >56-byte chunk index bug in winter-crypto 0.13.1).
#[inline]
pub fn hash_bytes_to_felts(bytes: &[u8]) -> Felt4 {
    use winterfell::crypto::ElementHasher;
    let mut elems = Vec::with_capacity(1 + bytes.len().div_ceil(4));
    elems.push(BaseElement::new(bytes.len() as u64));
    for chunk in bytes.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        elems.push(BaseElement::new(u32::from_le_bytes(buf) as u64));
    }
    let d = Rp64_256::hash_elements(&elems);
    let els = d.as_elements();
    [els[0], els[1], els[2], els[3]]
}

/// Deterministically maps an arbitrary 32-byte value (e.g., SHA3-256 digest, address, seed,
/// shared secret, asset ID, or blinding scalar) into 4 canonical Goldilocks elements.
#[inline]
pub fn bytes32_to_felts_hashed(b: &[u8; 32]) -> Felt4 {
    hash_bytes_to_felts(b)
}

/// Splits a `u128` into four 32-bit Goldilocks limbs `[l0, l1, l2, l3]` (little-endian).
#[inline]
pub fn u128_to_limbs(v: u128) -> Felt4 {
    [
        BaseElement::new((v & 0xFFFF_FFFF) as u64),
        BaseElement::new(((v >> 32) & 0xFFFF_FFFF) as u64),
        BaseElement::new(((v >> 64) & 0xFFFF_FFFF) as u64),
        BaseElement::new(((v >> 96) & 0xFFFF_FFFF) as u64),
    ]
}

/// Recombines four 32-bit limbs into a `u128`.
#[inline]
pub fn limbs_to_u128(l: &Felt4) -> u128 {
    (l[0].as_int() as u128)
        | ((l[1].as_int() as u128) << 32)
        | ((l[2].as_int() as u128) << 64)
        | ((l[3].as_int() as u128) << 96)
}

/// Single Rescue-Prime (`Rp64_256`) 8-to-4 compression with explicit capacity domain tag `cap0`.
#[inline]
pub fn rp_hash_8(cap0: u64, rate: [BaseElement; 8]) -> Felt4 {
    let mut state = [BaseElement::ZERO; Rp64_256::STATE_WIDTH];
    state[0] = BaseElement::new(cap0);
    state[4..12].copy_from_slice(&rate);
    Rp64_256::apply_permutation(&mut state);
    [state[4], state[5], state[6], state[7]]
}

#[inline]
pub fn concat_felt4(a: &Felt4, b: &Felt4) -> [BaseElement; 8] {
    [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}

/// Algebraic Merkle tree parent hash (`CAP_MERKLE_NODE = 8`, identical to `Rp64_256::merge`).
#[inline]
pub fn merkle_hash_felts(left: &Felt4, right: &Felt4) -> Felt4 {
    rp_hash_8(CAP_MERKLE_NODE, concat_felt4(left, right))
}

/// Algebraic Merkle parent hash on canonical 32-byte digests.
#[inline]
pub fn merkle_hash_bytes32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l = bytes32_to_felts_strict(left).unwrap_or_else(|_| bytes32_to_felts_hashed(left));
    let r = bytes32_to_felts_strict(right).unwrap_or_else(|_| bytes32_to_felts_hashed(right));
    felts_to_bytes32(&merkle_hash_felts(&l, &r))
}

/// Precomputed empty-subtree hashes for levels `0..=SHIELDED_TREE_DEPTH`.
/// Level 0 is the canonical zero leaf `[0, 0, 0, 0]`.
pub fn empty_subtree_hashes() -> [Felt4; SHIELDED_TREE_DEPTH + 1] {
    let mut zeros = [[BaseElement::ZERO; 4]; SHIELDED_TREE_DEPTH + 1];
    for lvl in 1..=SHIELDED_TREE_DEPTH {
        zeros[lvl] = merkle_hash_felts(&zeros[lvl - 1], &zeros[lvl - 1]);
    }
    zeros
}

/// Canonical zero-tree root as 32 bytes.
pub fn empty_note_tree_root_bytes() -> [u8; 32] {
    let z = empty_subtree_hashes();
    felts_to_bytes32(&z[SHIELDED_TREE_DEPTH])
}

/// Derives `spend_pk` from raw 32-byte `spend_key`.
#[inline]
pub fn derive_spend_pk_felts(spend_key_raw: &[u8; 32]) -> (Felt4, Felt4) {
    let sk = bytes32_to_felts_hashed(spend_key_raw);
    let spk = rp_hash_8(CAP_SPEND_PK, concat_felt4(&sk, &[BaseElement::ZERO; 4]));
    (sk, spk)
}

#[inline]
pub fn derive_spend_pk_bytes(spend_key_raw: &[u8; 32]) -> [u8; 32] {
    felts_to_bytes32(&derive_spend_pk_felts(spend_key_raw).1)
}

/// Derives unlinkable one-time `stealth_pk_hash` from `(spend_pk, shared_secret, blinding)`.
#[inline]
pub fn derive_stealth_tweak_felts(shared_secret: &[u8; 32], blinding: &[u8; 32]) -> Felt4 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(shared_secret);
    buf[32..].copy_from_slice(blinding);
    hash_bytes_to_felts(&buf)
}

#[inline]
pub fn derive_stealth_pk_hash_felts(spend_pk: &Felt4, tweak: &Felt4) -> Felt4 {
    rp_hash_8(CAP_STEALTH_PK, concat_felt4(spend_pk, tweak))
}

#[inline]
pub fn derive_stealth_pk_hash_bytes(
    spend_pk_bytes: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    let spk = bytes32_to_felts_strict(spend_pk_bytes)
        .unwrap_or_else(|_| bytes32_to_felts_hashed(spend_pk_bytes));
    let tweak = derive_stealth_tweak_felts(shared_secret, blinding);
    felts_to_bytes32(&derive_stealth_pk_hash_felts(&spk, &tweak))
}

/// Maps an arbitrary 32-byte `asset_id` to 4 Goldilocks elements (`[0; 32]` -> `[0; 4]`).
#[inline]
pub fn asset_id_to_felts(asset_id: &[u8; 32]) -> Felt4 {
    if *asset_id == [0u8; 32] {
        [BaseElement::ZERO; 4]
    } else {
        // `[ZK-04]` Always hash non-zero asset IDs unconditionally to avoid raw-vs-hashed collisions.
        bytes32_to_felts_hashed(asset_id)
    }
}

/// Computes canonical algebraic note commitment:
/// `body = H(0x103, [value_limbs(4), asset_id(4)])`
/// `owner_blind = H(0x104, [stealth_pk_hash(4), blinding_felts(4)])`
/// `cm = H(0x105, [body(4), owner_blind(4)])`
#[inline]
pub fn compute_note_commitment_felts(
    value: u128,
    stealth_pk_hash: &Felt4,
    asset_id: &Felt4,
    blinding_felts: &Felt4,
) -> (Felt4, Felt4, Felt4) {
    let body = rp_hash_8(CAP_NOTE_BODY, concat_felt4(&u128_to_limbs(value), asset_id));
    let owner_blind = rp_hash_8(
        CAP_NOTE_OWNER_BLIND,
        concat_felt4(stealth_pk_hash, blinding_felts),
    );
    let cm = rp_hash_8(CAP_NOTE_COMMITMENT, concat_felt4(&body, &owner_blind));
    (body, owner_blind, cm)
}

#[inline]
pub fn compute_note_commitment_bytes(
    value: u128,
    stealth_pk_hash_bytes: &[u8; 32],
    asset_id_bytes: &[u8; 32],
    blinding_raw: &[u8; 32],
) -> [u8; 32] {
    let stealth = bytes32_to_felts_strict(stealth_pk_hash_bytes)
        .unwrap_or_else(|_| bytes32_to_felts_hashed(stealth_pk_hash_bytes));
    let asset = asset_id_to_felts(asset_id_bytes);
    let blind = bytes32_to_felts_hashed(blinding_raw);
    let (_, _, cm) = compute_note_commitment_felts(value, &stealth, &asset, &blind);
    felts_to_bytes32(&cm)
}

/// Computes canonical unlinkable nullifier `H(0x106, [sk_felts, cm_felts])`.
#[inline]
pub fn compute_nullifier_felts(sk_felts: &Felt4, cm_felts: &Felt4) -> Felt4 {
    rp_hash_8(CAP_NULLIFIER, concat_felt4(sk_felts, cm_felts))
}

#[inline]
pub fn compute_nullifier_bytes(spend_key_raw: &[u8; 32], cm_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = bytes32_to_felts_hashed(spend_key_raw);
    let cm = bytes32_to_felts_strict(cm_bytes).unwrap_or_else(|_| bytes32_to_felts_hashed(cm_bytes));
    felts_to_bytes32(&compute_nullifier_felts(&sk, &cm))
}

/// Computes hiding value commitment `H(0x108, [value_limbs(4), blinding_felts(4)])`.
#[inline]
pub fn compute_value_commitment_felts(value: u128, blinding_felts: &Felt4) -> Felt4 {
    rp_hash_8(
        CAP_VALUE_COMMITMENT,
        concat_felt4(&u128_to_limbs(value), blinding_felts),
    )
}

#[inline]
pub fn compute_value_commitment_bytes(value: u128, blinding_raw: &[u8; 32]) -> [u8; 32] {
    let blind = bytes32_to_felts_hashed(blinding_raw);
    felts_to_bytes32(&compute_value_commitment_felts(value, &blind))
}

/// Computes STARK-provable anonymous contract caller tag:
/// `ctx = H(0x10A, [target_contract_felts(4), tag_salt_felts(4)])`
/// `caller_tag = H(0x109, [sk_felts(4), ctx(4)])`
///
/// - When `tag_salt == None` (`[0; 4]`): deterministic persistent contract-scoped anonymous identity
///   (unlinkable across contracts, unlinkable to `fort1...`, unforgeable without `spend_key`!).
/// - When `tag_salt == Some(salt)`: one-time ephemeral unlinkable caller tag.
#[inline]
pub fn derive_caller_tag_felts(
    sk_felts: &Felt4,
    target_contract_felts: &Felt4,
    tag_salt_felts: &Felt4,
) -> (Felt4, Felt4) {
    let ctx = rp_hash_8(
        CAP_CALLER_TAG_CTX,
        concat_felt4(target_contract_felts, tag_salt_felts),
    );
    let tag = rp_hash_8(CAP_CALLER_TAG, concat_felt4(sk_felts, &ctx));
    (ctx, tag)
}

#[inline]
pub fn target_contract_to_felts(contract_bytes: &[u8; 32]) -> Felt4 {
    if *contract_bytes == [0u8; 32] {
        [BaseElement::ZERO; 4]
    } else {
        bytes32_to_felts_hashed(contract_bytes)
    }
}

#[inline]
pub fn tag_salt_to_felts(ephemeral_salt: Option<&[u8; 32]>) -> Felt4 {
    match ephemeral_salt {
        None => [BaseElement::ZERO; 4],
        Some(s) if *s == [0u8; 32] => [BaseElement::ZERO; 4],
        Some(s) => bytes32_to_felts_hashed(s),
    }
}

#[inline]
pub fn derive_caller_tag_bytes(
    spend_key_raw: &[u8; 32],
    target_contract_bytes: &[u8; 32],
    ephemeral_salt: Option<&[u8; 32]>,
) -> [u8; 32] {
    let sk = bytes32_to_felts_hashed(spend_key_raw);
    let tc = target_contract_to_felts(target_contract_bytes);
    let salt = tag_salt_to_felts(ephemeral_salt);
    felts_to_bytes32(&derive_caller_tag_felts(&sk, &tc, &salt).1)
}
