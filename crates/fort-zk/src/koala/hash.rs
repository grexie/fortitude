//! Canonical KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 algebraic primitives
//! shared identically across Fortitude `v0.5.0` wallet STARKs, recursive aggregation,
//! depth-20 note commitment trees, and `FIP-114` Level 1 VM host primitives.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_symmetric::Permutation;
use std::sync::OnceLock;

#[inline]
fn cached_poseidon2_16() -> &'static Poseidon2KoalaBear<16> {
    static PERM: OnceLock<Poseidon2KoalaBear<16>> = OnceLock::new();
    PERM.get_or_init(default_koalabear_poseidon2_16)
}

/// KoalaBear prime modulus `p = 2^31 - 2^24 + 1 = 2_130_706_433`.
pub const KOALABEAR_MODULUS: u32 = 2_130_706_433;

/// Depth of the global shielded note commitment Merkle tree (`2^20 = 1,048,576` notes per epoch).
pub const KOALA_TREE_DEPTH: usize = 20;

/// 8 KoalaBear base field elements = canonical 248-bit algebraic digest, packed cleanly into `[u8; 32]`
/// as eight little-endian 32-bit integers (each strictly `< KOALABEAR_MODULUS`, MSB always `0`).
pub type KoalaDigest = [KoalaBear; 8];

/// Domain separators placed into Poseidon2-16 capacity lane `state[8]`.
pub const DOM_SPEND_PK: u32 = 0x4654_0101;
pub const DOM_STEALTH_PK: u32 = 0x4654_0102;
pub const DOM_NOTE_CM: u32 = 0x4654_0103;
pub const DOM_NULLIFIER: u32 = 0x4654_0104;
pub const DOM_VAL_CM: u32 = 0x4654_0105;
pub const DOM_TAG_CTX: u32 = 0x4654_0106;
pub const DOM_CALLER_TAG: u32 = 0x4654_0107;
pub const DOM_BYTES_HASH: u32 = 0x4654_0108;
/// Protocol V13 (`FIP-115` Mode B): hidden-amount `CustodyNote` commitment domain separator.
pub const DOM_CUSTODY_NOTE: u32 = 0x4654_0109;
/// Protocol V13 (`FIP-106` KoalaBear `StorageSealAir`): legacy 2-layer PoRep domain separators.
pub const DOM_SEAL_LABEL: u32 = 0x4654_0301;
pub const DOM_SEAL_COLUMN: u32 = 0x4654_0302;
pub const DOM_SEAL_ENCODE: u32 = 0x4654_0303;
/// Protocol V15+ (`STORAGE-001` `FIP-106` 11-layer Stacked DRG + Expander `KoalaSdrSealAir` `FTSEAL03`).
pub const DOM_SEAL_LABEL_V3: u32 = 0x4654_0311;
pub const DOM_SEAL_PARENTS_V3: u32 = 0x4654_0312;
pub const DOM_SEAL_COLUMN_V3: u32 = 0x4654_0313;
pub const DOM_SEAL_ENCODE_V3: u32 = 0x4654_0314;

/// Canonical domain separators for `FIP-114` Level 2 Private Contract Standards
/// (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`), all strictly `< KOALABEAR_MODULUS`.
pub const DOM_FRC34_OWNER: u32 = 0x4654_3401;
pub const DOM_FRC34_MAP: u32 = 0x4654_3402;
pub const DOM_FRC34_ENTRY: u32 = 0x4654_3403;
pub const DOM_FRC34_NF: u32 = 0x4654_3404;
pub const DOM_FRC34_KV: u32 = 0x4654_3405;
pub const DOM_FRC34_CTX: u32 = 0x4654_3406;
pub const DOM_FRC34_MINT_NF: u32 = 0x4654_3407;
pub const DOM_FRC34_KV_INIT: u32 = 0x4654_3408;
pub const DOM_FRC734_NFT: u32 = 0x4654_3701;
pub const DOM_FRC734_NF: u32 = 0x4654_3702;
pub const DOM_FRC3455_ENTRY: u32 = 0x4654_3501;
pub const DOM_FRC3455_NF: u32 = 0x4654_3502;
pub const DOM_FRC3455_MINT_NF: u32 = 0x4654_3503;
pub const DOM_FRC2634_SPENDER: u32 = 0x4654_2601;
pub const DOM_FRC2634_PERMIT: u32 = 0x4654_2602;
pub const DOM_FRC2634_NF: u32 = 0x4654_2603;
pub const DOM_FRC2634_CONSUME_NF: u32 = 0x4654_2604;
pub const DOM_FRC2634_SPEND: u32 = 0x4654_2605;
pub const DOM_FRC4634_SHARE: u32 = 0x4654_4601;
pub const DOM_FRC4634_NF: u32 = 0x4654_4602;
pub const DOM_FRC4634_DEPOSIT_NF: u32 = 0x4654_4603;
pub const DOM_FRC4634_YIELD_NF: u32 = 0x4654_4604;
pub const DOM_FRC4634_CLAIM: u32 = 0x4654_4605;
pub const DOM_FRC4634_CLAIM_NF: u32 = 0x4654_4606;

/// Converts 8 KoalaBear field elements to 32 canonical little-endian bytes.
#[inline]
pub fn koala_digest_to_bytes32(d: &KoalaDigest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, el) in d.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&el.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Strictly decodes 32 little-endian bytes into 8 canonical KoalaBear field elements.
/// Rejects any 32-bit lane `>= KOALABEAR_MODULUS` to prevent non-canonical malleability.
#[inline]
pub fn bytes32_to_koala_strict(b: &[u8; 32]) -> Result<KoalaDigest, String> {
    let mut out = [KoalaBear::ZERO; 8];
    for i in 0..8 {
        let v = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        if v >= KOALABEAR_MODULUS {
            return Err(format!(
                "non-canonical KoalaBear lane {i}: {v:#x} >= modulus {KOALABEAR_MODULUS:#x}"
            ));
        }
        out[i] = KoalaBear::from_u32(v);
    }
    Ok(out)
}

/// Applies the canonical KoalaBear width-16 Poseidon2 permutation in place.
#[inline]
pub fn poseidon2_16_permute(state: &mut [KoalaBear; 16]) {
    cached_poseidon2_16().permute_mut(state);
}

/// Domain-separated Poseidon2-16 overwrite sponge over 8-felt rate blocks (fixed-arity legacy v1).
///
/// Sets capacity lane `state[8] = dom` (`state[9..16] = 0`) and absorbs each `blk`
/// into `state[0..8]` followed by `default_koalabear_poseidon2_16()`.
///
/// **Security note (`ZK-007`):** Only use `p2_sponge` for fixed-arity inputs with a dedicated
/// domain tag. For any variable-length inputs, use [`p2_sponge_v2`] or [`p2_sponge_felts_v2`]
/// which bind exact input length into capacity and apply `10*` framing.
#[inline]
pub fn p2_sponge(dom: u32, blocks: &[KoalaDigest]) -> KoalaDigest {
    assert!(
        dom < KOALABEAR_MODULUS,
        "p2_sponge domain {dom:#x} >= KOALABEAR_MODULUS"
    );
    let perm = cached_poseidon2_16();
    let mut st = [KoalaBear::ZERO; 16];
    st[8] = KoalaBear::from_u32(dom);
    if blocks.is_empty() {
        perm.permute_mut(&mut st);
    } else {
        for blk in blocks {
            st[0..8].copy_from_slice(blk);
            perm.permute_mut(&mut st);
        }
    }
    st[0..8].try_into().unwrap()
}

/// Length-framed domain-separated Poseidon2-16 sponge over variable-length 8-felt `KoalaDigest`
/// blocks (`ZK-007`).
///
/// Binds `dom` in `state[8]`, exact `blocks.len()` in `state[9]`, and v2 framing marker `1`
/// in `state[10]`, and uses additive (XOR-free algebraic) absorption into rate lanes `state[0..8]`
/// with a final `10*` terminator permutation so empty inputs, zero blocks, and trailing zero
/// blocks can never collide (`p2_sponge_v2(dom, &[]) != p2_sponge_v2(dom, &[[0; 8]])` and
/// `p2_sponge_v2(dom, &[x]) != p2_sponge_v2(dom, &[x, [0; 8]])`).
#[inline]
pub fn p2_sponge_v2(dom: u32, blocks: &[KoalaDigest]) -> KoalaDigest {
    assert!(
        dom < KOALABEAR_MODULUS,
        "p2_sponge_v2 domain {dom:#x} >= KOALABEAR_MODULUS"
    );
    let len_u32 = u32::try_from(blocks.len())
        .expect("p2_sponge_v2 block count exceeds u32");
    assert!(
        len_u32 < KOALABEAR_MODULUS,
        "p2_sponge_v2 block count {len_u32} >= KOALABEAR_MODULUS"
    );
    let perm = cached_poseidon2_16();
    let mut st = [KoalaBear::ZERO; 16];
    st[8] = KoalaBear::from_u32(dom);
    st[9] = KoalaBear::from_u32(len_u32);
    st[10] = KoalaBear::ONE;
    for blk in blocks {
        for i in 0..8 {
            st[i] += blk[i];
        }
        perm.permute_mut(&mut st);
    }
    // Explicit 10* padding finalization block guarantees empty input is distinct from any block.
    st[0] += KoalaBear::ONE;
    perm.permute_mut(&mut st);
    st[0..8].try_into().unwrap()
}

/// Length-framed domain-separated Poseidon2-16 sponge over arbitrary-length `KoalaBear` field
/// element slices (`ZK-007`).
///
/// Binds `dom` in `state[8]`, exact `felts.len()` in `state[9]`, and v2 felt-mode tag `2` in
/// `state[10]`, absorbs 8-felt rate chunks additively, and appends a `10*` pad element.
#[inline]
pub fn p2_sponge_felts_v2(dom: u32, felts: &[KoalaBear]) -> KoalaDigest {
    assert!(
        dom < KOALABEAR_MODULUS,
        "p2_sponge_felts_v2 domain {dom:#x} >= KOALABEAR_MODULUS"
    );
    let len_u32 = u32::try_from(felts.len())
        .expect("p2_sponge_felts_v2 felt count exceeds u32");
    assert!(
        len_u32 < KOALABEAR_MODULUS,
        "p2_sponge_felts_v2 felt count {len_u32} >= KOALABEAR_MODULUS"
    );
    let perm = cached_poseidon2_16();
    let mut st = [KoalaBear::ZERO; 16];
    st[8] = KoalaBear::from_u32(dom);
    st[9] = KoalaBear::from_u32(len_u32);
    st[10] = KoalaBear::from_u32(2);
    let mut idx = 0usize;
    for &x in felts {
        st[idx] += x;
        idx += 1;
        if idx == 8 {
            perm.permute_mut(&mut st);
            idx = 0;
        }
    }
    // Explicit 10* padding at the next rate lane.
    st[idx] += KoalaBear::ONE;
    perm.permute_mut(&mut st);
    st[0..8].try_into().unwrap()
}

/// Canonical 2-to-1 Poseidon2-16 Merkle compression `P2(left[0..8] || right[0..8])[0..8]`.
#[inline]
pub fn p2_merkle(left: KoalaDigest, right: KoalaDigest) -> KoalaDigest {
    let perm = cached_poseidon2_16();
    let mut st = [KoalaBear::ZERO; 16];
    st[0..8].copy_from_slice(&left);
    st[8..16].copy_from_slice(&right);
    perm.permute_mut(&mut st);
    st[0..8].try_into().unwrap()
}

/// Deterministically hashes an arbitrary byte slice into a canonical 8-felt `KoalaDigest`
/// via injective 3-byte (24-bit < 31-bit) packing plus byte length prefix through Poseidon2-16.
#[inline]
pub fn hash_bytes_to_koala(bytes: &[u8]) -> KoalaDigest {
    let perm = cached_poseidon2_16();
    let mut st = [KoalaBear::ZERO; 16];
    st[8] = KoalaBear::from_u32(DOM_BYTES_HASH);
    // Pack byte length into low 24-bit chunks so lengths up to 2^48 are injective.
    let len = bytes.len() as u64;
    let mut felts = Vec::with_capacity(2 + bytes.len().div_ceil(3));
    felts.push(KoalaBear::from_u32((len & 0x00FF_FFFF) as u32));
    felts.push(KoalaBear::from_u32(((len >> 24) & 0x00FF_FFFF) as u32));
    for chunk in bytes.chunks(3) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        felts.push(KoalaBear::from_u32(u32::from_le_bytes(buf)));
    }
    for block in felts.chunks(8) {
        for i in 0..8 {
            st[i] = block.get(i).copied().unwrap_or(KoalaBear::ZERO);
        }
        perm.permute_mut(&mut st);
    }
    st[0..8].try_into().unwrap()
}

/// Deterministically hashes arbitrary bytes into a 32-byte canonical KoalaBear digest.
/// Used by `FIP-114` Level 1 `solid:crypto-pq/primitives::poseidon2-hash`.
#[inline]
pub fn hash_bytes_to_koala_bytes32(bytes: &[u8]) -> [u8; 32] {
    koala_digest_to_bytes32(&hash_bytes_to_koala(bytes))
}

/// Deterministically maps an arbitrary 32-byte value (seed, blinding, SHA3 digest, address)
/// into a canonical 8-felt `KoalaDigest`.
#[inline]
pub fn bytes32_to_koala_hashed(b: &[u8; 32]) -> KoalaDigest {
    hash_bytes_to_koala(b)
}

/// Splits a `u128` into 5 canonical KoalaBear limbs: 4 × 26-bit + 1 × 24-bit = 128 bits.
#[inline]
pub fn u128_to_limbs5(v: u128) -> [KoalaBear; 5] {
    const MASK26: u128 = (1 << 26) - 1;
    [
        KoalaBear::from_u32((v & MASK26) as u32),
        KoalaBear::from_u32(((v >> 26) & MASK26) as u32),
        KoalaBear::from_u32(((v >> 52) & MASK26) as u32),
        KoalaBear::from_u32(((v >> 78) & MASK26) as u32),
        KoalaBear::from_u32((v >> 104) as u32),
    ]
}

/// Recombines 5 canonical KoalaBear limbs (4 × 26-bit + 1 × 24-bit) back into a `u128`.
#[inline]
pub fn limbs5_to_u128(l: &[KoalaBear; 5]) -> u128 {
    debug_assert!(l[0].as_canonical_u32() < (1 << 26));
    debug_assert!(l[1].as_canonical_u32() < (1 << 26));
    debug_assert!(l[2].as_canonical_u32() < (1 << 26));
    debug_assert!(l[3].as_canonical_u32() < (1 << 26));
    debug_assert!(l[4].as_canonical_u32() < (1 << 24));
    (l[0].as_canonical_u32() as u128)
        | ((l[1].as_canonical_u32() as u128) << 26)
        | ((l[2].as_canonical_u32() as u128) << 52)
        | ((l[3].as_canonical_u32() as u128) << 78)
        | ((l[4].as_canonical_u32() as u128) << 104)
}

/// Checked recombination of 5 canonical KoalaBear limbs (4 × 26-bit + 1 × 24-bit) into `u128`.
#[inline]
pub fn try_limbs5_to_u128(l: &[KoalaBear; 5]) -> Result<u128, String> {
    for (i, limb) in l.iter().enumerate() {
        let cap = if i < 4 { 1u32 << 26 } else { 1u32 << 24 };
        if limb.as_canonical_u32() >= cap {
            return Err(format!(
                "limbs5[{i}] value {} exceeds cap {cap}",
                limb.as_canonical_u32()
            ));
        }
    }
    Ok(limbs5_to_u128(l))
}

#[inline]
pub fn limbs5_pad8(l: [KoalaBear; 5]) -> KoalaDigest {
    [
        l[0],
        l[1],
        l[2],
        l[3],
        l[4],
        KoalaBear::ZERO,
        KoalaBear::ZERO,
        KoalaBear::ZERO,
    ]
}

/// Algebraic Poseidon2 Merkle parent hash on 32-byte digests (falls back to hashing if non-canonical).
#[deprecated(
    note = "ZK-006: non-strict fallback helper hashes non-canonical bytes; use koala_merkle_hash_bytes32_strict instead"
)]
#[inline]
pub fn koala_merkle_hash_bytes32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l = bytes32_to_koala_strict(left).unwrap_or_else(|_| bytes32_to_koala_hashed(left));
    let r = bytes32_to_koala_strict(right).unwrap_or_else(|_| bytes32_to_koala_hashed(right));
    koala_digest_to_bytes32(&p2_merkle(l, r))
}

/// Strict 2-to-1 Poseidon2 Merkle compression rejecting non-canonical KoalaBear inputs
/// (used by `FIP-114` Level 1 `solid:crypto-pq/primitives::poseidon2-compress`).
#[inline]
pub fn koala_merkle_hash_bytes32_strict(
    left: &[u8; 32],
    right: &[u8; 32],
) -> Result<[u8; 32], String> {
    let l = bytes32_to_koala_strict(left)?;
    let r = bytes32_to_koala_strict(right)?;
    Ok(koala_digest_to_bytes32(&p2_merkle(l, r)))
}

/// Precomputed empty-subtree hashes for levels `0..=KOALA_TREE_DEPTH`.
/// Level 0 is the canonical zero leaf `[0; 8]`.
pub fn koala_empty_subtree_hashes() -> [KoalaDigest; KOALA_TREE_DEPTH + 1] {
    let mut zeros = [[KoalaBear::ZERO; 8]; KOALA_TREE_DEPTH + 1];
    for lvl in 1..=KOALA_TREE_DEPTH {
        zeros[lvl] = p2_merkle(zeros[lvl - 1], zeros[lvl - 1]);
    }
    zeros
}

/// Canonical zero-tree root as 32 bytes.
pub fn koala_empty_note_tree_root_bytes() -> [u8; 32] {
    let z = koala_empty_subtree_hashes();
    koala_digest_to_bytes32(&z[KOALA_TREE_DEPTH])
}

/// Derives `(sk_digest, spend_pk)` from raw 32-byte `spend_key`.
#[inline]
pub fn koala_derive_spend_pk(spend_key_raw: &[u8; 32]) -> (KoalaDigest, KoalaDigest) {
    let sk = bytes32_to_koala_hashed(spend_key_raw);
    let spk = p2_sponge(DOM_SPEND_PK, &[sk]);
    (sk, spk)
}

#[inline]
pub fn koala_derive_spend_pk_bytes(spend_key_raw: &[u8; 32]) -> [u8; 32] {
    koala_digest_to_bytes32(&koala_derive_spend_pk(spend_key_raw).1)
}

/// Derives stealth tweak digest from `(shared_secret, blinding)`.
#[inline]
pub fn koala_derive_stealth_tweak(shared_secret: &[u8; 32], blinding: &[u8; 32]) -> KoalaDigest {
    let mut buf = zeroize::Zeroizing::new([0u8; 64]);
    buf[..32].copy_from_slice(shared_secret);
    buf[32..].copy_from_slice(blinding);
    hash_bytes_to_koala(&*buf)
}

#[inline]
pub fn koala_derive_stealth_pk_hash(spend_pk: &KoalaDigest, tweak: &KoalaDigest) -> KoalaDigest {
    p2_sponge(DOM_STEALTH_PK, &[*spend_pk, *tweak])
}

/// Strictly derives stealth public key hash from a canonical KoalaBear `spend_pk_bytes`.
/// Rejects non-canonical `spend_pk_bytes` instead of silently hashing them.
#[inline]
pub fn try_koala_derive_stealth_pk_hash_bytes(
    spend_pk_bytes: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> Result<[u8; 32], String> {
    let spk = bytes32_to_koala_strict(spend_pk_bytes)?;
    let tweak = koala_derive_stealth_tweak(shared_secret, blinding);
    Ok(koala_digest_to_bytes32(&koala_derive_stealth_pk_hash(
        &spk, &tweak,
    )))
}

#[deprecated(
    note = "ZK-006: non-strict fallback helper; use try_koala_derive_stealth_pk_hash_bytes instead"
)]
#[inline]
pub fn koala_derive_stealth_pk_hash_bytes(
    spend_pk_bytes: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    let spk = bytes32_to_koala_strict(spend_pk_bytes)
        .unwrap_or_else(|_| bytes32_to_koala_hashed(spend_pk_bytes));
    let tweak = koala_derive_stealth_tweak(shared_secret, blinding);
    koala_digest_to_bytes32(&koala_derive_stealth_pk_hash(&spk, &tweak))
}

#[inline]
pub fn koala_asset_id_to_digest(asset_id: &[u8; 32]) -> KoalaDigest {
    if *asset_id == [0u8; 32] {
        [KoalaBear::ZERO; 8]
    } else {
        // `[ZK-04]` Always hash non-zero asset IDs unconditionally (matching `koala_target_contract_to_digest`)
        // to eliminate deterministic cross-asset collisions between raw and hashed 32-byte IDs!
        bytes32_to_koala_hashed(asset_id)
    }
}

/// Computes canonical v0.5.0 KoalaBear Poseidon2 note commitment:
/// `cm = P2Sponge(DOM_NOTE_CM, [stealth_pk_hash, asset_id, limbs5_pad8(value), blinding])`.
#[inline]
pub fn koala_compute_note_commitment(
    value: u128,
    stealth_pk_hash: &KoalaDigest,
    asset_id: &KoalaDigest,
    blinding: &KoalaDigest,
) -> KoalaDigest {
    p2_sponge(
        DOM_NOTE_CM,
        &[
            *stealth_pk_hash,
            *asset_id,
            limbs5_pad8(u128_to_limbs5(value)),
            *blinding,
        ],
    )
}

/// Strictly computes canonical KoalaBear note commitment, rejecting non-canonical `stealth_pk_hash_bytes`.
#[inline]
pub fn try_koala_compute_note_commitment_bytes(
    value: u128,
    stealth_pk_hash_bytes: &[u8; 32],
    asset_id_bytes: &[u8; 32],
    blinding_raw: &[u8; 32],
) -> Result<[u8; 32], String> {
    let stealth = bytes32_to_koala_strict(stealth_pk_hash_bytes)?;
    let asset = koala_asset_id_to_digest(asset_id_bytes);
    let blind = bytes32_to_koala_hashed(blinding_raw);
    Ok(koala_digest_to_bytes32(&koala_compute_note_commitment(
        value, &stealth, &asset, &blind,
    )))
}

#[deprecated(
    note = "ZK-006: non-strict fallback helper; use try_koala_compute_note_commitment_bytes instead"
)]
#[inline]
pub fn koala_compute_note_commitment_bytes(
    value: u128,
    stealth_pk_hash_bytes: &[u8; 32],
    asset_id_bytes: &[u8; 32],
    blinding_raw: &[u8; 32],
) -> [u8; 32] {
    let stealth = bytes32_to_koala_strict(stealth_pk_hash_bytes)
        .unwrap_or_else(|_| bytes32_to_koala_hashed(stealth_pk_hash_bytes));
    let asset = koala_asset_id_to_digest(asset_id_bytes);
    let blind = bytes32_to_koala_hashed(blinding_raw);
    koala_digest_to_bytes32(&koala_compute_note_commitment(
        value, &stealth, &asset, &blind,
    ))
}

/// Computes canonical unlinkable nullifier `P2Sponge(DOM_NULLIFIER, [sk, cm])`.
#[inline]
pub fn koala_compute_nullifier(sk: &KoalaDigest, cm: &KoalaDigest) -> KoalaDigest {
    p2_sponge(DOM_NULLIFIER, &[*sk, *cm])
}

/// Strictly computes canonical KoalaBear nullifier, rejecting non-canonical `cm_bytes`.
#[inline]
pub fn try_koala_compute_nullifier_bytes(
    spend_key_raw: &[u8; 32],
    cm_bytes: &[u8; 32],
) -> Result<[u8; 32], String> {
    let sk = bytes32_to_koala_hashed(spend_key_raw);
    let cm = bytes32_to_koala_strict(cm_bytes)?;
    Ok(koala_digest_to_bytes32(&koala_compute_nullifier(&sk, &cm)))
}

#[deprecated(
    note = "ZK-006: non-strict fallback helper; use try_koala_compute_nullifier_bytes instead"
)]
#[inline]
pub fn koala_compute_nullifier_bytes(spend_key_raw: &[u8; 32], cm_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = bytes32_to_koala_hashed(spend_key_raw);
    let cm = bytes32_to_koala_strict(cm_bytes).unwrap_or_else(|_| bytes32_to_koala_hashed(cm_bytes));
    koala_digest_to_bytes32(&koala_compute_nullifier(&sk, &cm))
}

/// Computes hiding value commitment `P2Sponge(DOM_VAL_CM, [asset_id, limbs5_pad8(value), blinding])`.
#[inline]
pub fn koala_compute_value_commitment(
    asset_id: &KoalaDigest,
    value: u128,
    blinding: &KoalaDigest,
) -> KoalaDigest {
    p2_sponge(
        DOM_VAL_CM,
        &[*asset_id, limbs5_pad8(u128_to_limbs5(value)), *blinding],
    )
}

/// Computes hiding value commitment for an explicit `asset_id_bytes`.
#[inline]
pub fn koala_compute_value_commitment_for_asset_bytes(
    asset_id_bytes: &[u8; 32],
    value: u128,
    blinding_raw: &[u8; 32],
) -> [u8; 32] {
    let asset = koala_asset_id_to_digest(asset_id_bytes);
    let blind = bytes32_to_koala_hashed(blinding_raw);
    koala_digest_to_bytes32(&koala_compute_value_commitment(&asset, value, &blind))
}

#[inline]
pub fn koala_compute_value_commitment_bytes(value: u128, blinding_raw: &[u8; 32]) -> [u8; 32] {
    koala_compute_value_commitment_for_asset_bytes(&[0u8; 32], value, blinding_raw)
}

#[inline]
pub fn koala_target_contract_to_digest(contract_bytes: &[u8; 32]) -> KoalaDigest {
    if *contract_bytes == [0u8; 32] {
        [KoalaBear::ZERO; 8]
    } else {
        bytes32_to_koala_hashed(contract_bytes)
    }
}

#[inline]
pub fn koala_tag_salt_to_digest(ephemeral_salt: Option<&[u8; 32]>) -> KoalaDigest {
    match ephemeral_salt {
        None => [KoalaBear::ZERO; 8],
        Some(s) if *s == [0u8; 32] => [KoalaBear::ZERO; 8],
        Some(s) => bytes32_to_koala_hashed(s),
    }
}

/// Computes STARK-provable anonymous contract caller tag:
/// `tag_ctx = P2Sponge(DOM_TAG_CTX, [target_contract, tag_salt])`
/// `caller_tag = P2Sponge(DOM_CALLER_TAG, [sk, tag_ctx])`
#[inline]
pub fn koala_derive_caller_tag(
    sk: &KoalaDigest,
    target_contract: &KoalaDigest,
    tag_salt: &KoalaDigest,
) -> (KoalaDigest, KoalaDigest) {
    let ctx = p2_sponge(DOM_TAG_CTX, &[*target_contract, *tag_salt]);
    let tag = p2_sponge(DOM_CALLER_TAG, &[*sk, ctx]);
    (ctx, tag)
}

#[inline]
pub fn koala_derive_caller_tag_bytes(
    spend_key_raw: &[u8; 32],
    target_contract_bytes: &[u8; 32],
    ephemeral_salt: Option<&[u8; 32]>,
) -> [u8; 32] {
    let sk = bytes32_to_koala_hashed(spend_key_raw);
    let tc = koala_target_contract_to_digest(target_contract_bytes);
    let salt = koala_tag_salt_to_digest(ephemeral_salt);
    koala_digest_to_bytes32(&koala_derive_caller_tag(&sk, &tc, &salt).1)
}

/// Computes canonical `FIP-115` Mode B hidden-amount `CustodyNote` commitment:
/// `P2Sponge(DOM_CUSTODY_NOTE, [contract_digest, val_cm])`.
#[inline]
pub fn koala_compute_custody_note_commitment(
    contract_digest: &KoalaDigest,
    val_cm: &KoalaDigest,
) -> KoalaDigest {
    p2_sponge(DOM_CUSTODY_NOTE, &[*contract_digest, *val_cm])
}

/// Strictly computes canonical 32-byte `FIP-115` Mode B `CustodyNote` commitment,
/// rejecting non-canonical `val_cm_bytes`.
#[inline]
pub fn try_koala_compute_custody_note_commitment_bytes(
    contract_bytes: &[u8; 32],
    val_cm_bytes: &[u8; 32],
) -> Result<[u8; 32], String> {
    let contract_digest = koala_target_contract_to_digest(contract_bytes);
    let val_cm = bytes32_to_koala_strict(val_cm_bytes)?;
    Ok(koala_digest_to_bytes32(
        &koala_compute_custody_note_commitment(&contract_digest, &val_cm),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zk006_p2_sponge_v2_domain_separated_from_p2_merkle() {
        let x: KoalaDigest = std::array::from_fn(|i| KoalaBear::from_u32(i as u32 + 42));
        let mut dom_pad = [KoalaBear::ZERO; 8];
        dom_pad[0] = KoalaBear::from_u32(DOM_SPEND_PK);
        assert_ne!(
            p2_sponge_v2(DOM_SPEND_PK, &[x]),
            p2_merkle(x, dom_pad),
            "ZK-006: p2_sponge_v2(DOM_SPEND_PK, &[x]) must not collide with p2_merkle(x, [DOM_SPEND_PK, 0..0])"
        );
    }
}
