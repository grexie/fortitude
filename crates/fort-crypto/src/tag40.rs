//! Contract-and-chain-bound 40-byte caller tags (`tag40`, `ft1...` Base36).
//!
//! # Specification (`FIP-4` / `FIP-115` / `FIP-116`)
//! A `tag40` binds a 32-byte contract-scoped KoalaBear Poseidon2 caller tag (or 32-byte contract
//! address in contract-to-contract calls) to BOTH its consensus `chain_id` and its target
//! `contract_addr` via a 64-bit FIPS 202 `SHA3-256` checksum:
//!
//! ```text
//! tag40 (40 bytes) = raw_tag (32 bytes) || checksum (8 bytes)
//!
//! If raw_tag == [0; 32]:
//!   tag40 = [0; 40]   // canonical zero / null sentinel `tag40(0)`
//! Else:
//!   checksum = SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]
//! ```
//!
//! # Human String Representation (`ft1` + 62-char Base36 = 65 chars)
//! The 40 bytes are interpreted as a big-endian 320-bit unsigned integer, encoded as a fixed-width
//! 62-character lowercase Base36 string (`0-9a-z`, left-padded with `'0'`; `36^62 > 2^320 > 36^61`),
//! and prefixed with `"ft1"` (65 characters total, zero punctuation for clean double-click copy).
//!
//! Any typo, wrong target contract (e.g., Advisory Pool vs. Investor Pool vs. DAO vs. FRC-20), or
//! cross-chain paste (Mainnet `4134` vs. Maranaia `4314`) fails checksum verification both in
//! client UIs/SDKs and natively on-chain in Solid VM (`verify-tag40`) / Forlica (`tag40`).

use crate::address::Address;
use crate::pq::sha3_256;
use anyhow::{anyhow, bail, Result};
use std::fmt;

/// Domain separation prefix for the 8-byte `tag40` contract+chain checksum.
pub const TAG40_DOMAIN_SEP: &[u8] = b"fort:tag40:v1:";
/// Human-readable prefix for Base36-encoded `tag40` strings (`ft1` + 62 Base36 chars = 65 chars).
pub const TAG40_PREFIX: &str = "ft1";
/// Fixed width of the Base36 body (`ceil(320 / log2(36)) = 62`).
pub const TAG40_BASE36_LEN: usize = 62;
/// Total canonical string length (`"ft1"` + 62 Base36 digits).
pub const TAG40_STR_LEN: usize = 65;
/// Canonical wire length in bytes (`32B raw_tag || 8B checksum`).
pub const TAG40_BYTE_LEN: usize = 40;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Computes the 8-byte contract-and-chain-bound checksum for a non-zero 32-byte `raw_tag`.
pub fn tag40_checksum(chain_id: u64, contract_addr: Address, raw_tag: &[u8; 32]) -> [u8; 8] {
    let mut preimage = [0u8; 14 + 8 + 32 + 32];
    preimage[0..14].copy_from_slice(TAG40_DOMAIN_SEP);
    preimage[14..22].copy_from_slice(&chain_id.to_le_bytes());
    preimage[22..54].copy_from_slice(contract_addr.as_bytes());
    preimage[54..86].copy_from_slice(raw_tag);
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

/// Derives the canonical 40-byte `tag40` for `(raw_tag, chain_id, contract_addr)`.
/// Returns `[0u8; 40]` for the canonical zero sentinel `raw_tag == [0u8; 32]`.
pub fn derive_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: Address) -> [u8; 40] {
    if raw_tag == [0u8; 32] {
        return [0u8; 40];
    }
    let cksum = tag40_checksum(chain_id, contract_addr, &raw_tag);
    let mut out = [0u8; 40];
    out[0..32].copy_from_slice(&raw_tag);
    out[32..40].copy_from_slice(&cksum);
    out
}

/// Verifies that `tag40` is either the canonical zero sentinel `[0u8; 40]` or carries the valid
/// 8-byte checksum for `(chain_id, contract_addr)`.
/// Rejects malformed zero tags (`[0u8; 32] || nonzero_checksum`) as well as any mismatch.
pub fn verify_tag40(tag40: &[u8; 40], chain_id: u64, contract_addr: Address) -> bool {
    let raw: &[u8; 32] = tag40[0..32].try_into().expect("32 bytes");
    if *raw == [0u8; 32] {
        return tag40[32..40] == [0u8; 8];
    }
    let expected = tag40_checksum(chain_id, contract_addr, raw);
    tag40[32..40] == expected
}

/// Strictly verifies a non-zero `tag40` for `(chain_id, contract_addr)`.
pub fn verify_tag40_nonzero(tag40: &[u8; 40], chain_id: u64, contract_addr: Address) -> bool {
    tag40[0..32] != [0u8; 32] && verify_tag40(tag40, chain_id, contract_addr)
}

/// Encodes a 40-byte `tag40` into its canonical 65-character `"ft1" + 62-char lowercase Base36` form.
pub fn encode_tag40_base36(tag40: &[u8; 40]) -> String {
    let mut buf = *tag40;
    let mut digits = [b'0'; TAG40_BASE36_LEN];
    for pos in (0..TAG40_BASE36_LEN).rev() {
        let mut rem: u32 = 0;
        for byte in buf.iter_mut() {
            let acc = (rem << 8) | (*byte as u32);
            *byte = (acc / 36) as u8;
            rem = acc % 36;
        }
        digits[pos] = BASE36_ALPHABET[rem as usize];
    }
    debug_assert!(
        buf.iter().all(|&b| b == 0),
        "36^62 > 2^320 guarantees all 40 bytes reduce to zero"
    );
    let mut out = String::with_capacity(TAG40_STR_LEN);
    out.push_str(TAG40_PREFIX);
    out.push_str(std::str::from_utf8(&digits).expect("ASCII base36"));
    out
}

/// Decodes a `"ft1" + 62-char Base36` string into raw 40 bytes without checking contract binding.
/// Rejects wrong prefix, wrong length, non-Base36 characters, and values `>= 2^320`.
pub fn decode_tag40_base36_unchecked(s: &str) -> Result<[u8; 40]> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix(TAG40_PREFIX)
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or_else(|| anyhow!("tag40 must start with '{TAG40_PREFIX}' prefix"))?;
    if body.len() != TAG40_BASE36_LEN {
        bail!(
            "tag40 must be {TAG40_STR_LEN} characters ('{TAG40_PREFIX}' + {TAG40_BASE36_LEN} base36 chars), got {}",
            trimmed.len()
        );
    }
    let mut out = [0u8; 40];
    for ch in body.bytes() {
        let digit: u32 = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'a'..=b'z' => (ch - b'a' + 10) as u32,
            b'A'..=b'Z' => (ch - b'A' + 10) as u32,
            _ => bail!("invalid base36 character '{}' in tag40", ch as char),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            bail!("tag40 base36 value overflows 40 bytes (320 bits)");
        }
    }
    Ok(out)
}

/// Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chain_id, contract_addr)`.
pub fn decode_tag40_base36(s: &str, chain_id: u64, contract_addr: Address) -> Result<[u8; 40]> {
    let bytes = decode_tag40_base36_unchecked(s)?;
    if !verify_tag40(&bytes, chain_id, contract_addr) {
        bail!(
            "tag40 checksum mismatch: this tag is not designated for contract {} on chain {}",
            contract_addr.to_bech32m(),
            chain_id
        );
    }
    Ok(bytes)
}

/// Convenience helper: derives `tag40` from a 32-byte `raw_tag` and formats it as `"ft1..."` Base36.
pub fn format_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: Address) -> String {
    encode_tag40_base36(&derive_tag40(raw_tag, chain_id, contract_addr))
}

/// Strongly-typed 40-byte contract-and-chain-bound Fortitude caller tag (`ft1...` Base36).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag40(pub [u8; 40]);

impl Default for Tag40 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Tag40 {
    pub const ZERO: Self = Self([0u8; 40]);

    pub fn derive(raw_tag: [u8; 32], chain_id: u64, contract_addr: Address) -> Self {
        Self(derive_tag40(raw_tag, chain_id, contract_addr))
    }

    pub fn raw(&self) -> [u8; 32] {
        self.0[0..32].try_into().expect("32 bytes")
    }

    pub fn checksum(&self) -> [u8; 8] {
        self.0[32..40].try_into().expect("8 bytes")
    }

    pub fn as_bytes(&self) -> &[u8; 40] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 40]
    }

    pub fn verify(&self, chain_id: u64, contract_addr: Address) -> bool {
        verify_tag40(&self.0, chain_id, contract_addr)
    }

    pub fn to_base36(&self) -> String {
        encode_tag40_base36(&self.0)
    }

    pub fn from_base36(s: &str, chain_id: u64, contract_addr: Address) -> Result<Self> {
        Ok(Self(decode_tag40_base36(s, chain_id, contract_addr)?))
    }

    pub fn from_base36_unchecked(s: &str) -> Result<Self> {
        Ok(Self(decode_tag40_base36_unchecked(s)?))
    }
}

impl fmt::Debug for Tag40 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag40({})", self.to_base36())
    }
}

impl fmt::Display for Tag40 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base36())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag40_roundtrip_and_contract_chain_binding() {
        let raw = hex::decode("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b")
            .unwrap();
        let raw32: [u8; 32] = raw.try_into().unwrap();
        let advisory_4314 =
            Address::from_bech32m("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g")
                .unwrap();
        let investor_4314 =
            Address::from_bech32m("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu")
                .unwrap();

        let tag = Tag40::derive(raw32, 4314, advisory_4314);
        assert!(tag.verify(4314, advisory_4314));
        assert!(!tag.verify(4314, investor_4314), "wrong contract MUST fail");
        assert!(!tag.verify(4134, advisory_4314), "wrong chain MUST fail");

        let b36 = tag.to_base36();
        assert_eq!(b36.len(), 65);
        assert!(b36.starts_with("ft1"));
        assert!(b36[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'z').contains(&b)));

        let decoded = Tag40::from_base36(&b36, 4314, advisory_4314).unwrap();
        assert_eq!(decoded, tag);
        assert_eq!(decoded.raw(), raw32);

        // Case-insensitive decode accepted
        let upper = b36.to_ascii_uppercase();
        assert_eq!(Tag40::from_base36(&upper, 4314, advisory_4314).unwrap(), tag);

        // Single character flip MUST fail
        let mut flipped = b36.clone().into_bytes();
        flipped[20] = if flipped[20] == b'a' { b'b' } else { b'a' };
        let flipped_str = String::from_utf8(flipped).unwrap();
        assert!(Tag40::from_base36(&flipped_str, 4314, advisory_4314).is_err());

        // Wrong contract / chain MUST fail on decode
        assert!(Tag40::from_base36(&b36, 4314, investor_4314).is_err());
        assert!(Tag40::from_base36(&b36, 4134, advisory_4314).is_err());

        // Zero sentinel roundtrip & malformed zero rejection
        let z = Tag40::derive([0u8; 32], 4314, advisory_4314);
        assert_eq!(z, Tag40::ZERO);
        assert!(z.verify(4314, advisory_4314));
        assert!(!verify_tag40_nonzero(&z.0, 4314, advisory_4314));
        assert_eq!(z.to_base36(), format!("ft1{}", "0".repeat(62)));
        let mut bad_zero = [0u8; 40];
        bad_zero[39] = 1;
        assert!(!verify_tag40(&bad_zero, 4314, advisory_4314));

        // Max 40-byte value (`0xff * 40`) roundtrips cleanly, while `ft1` + 62 `'z'` overflows 320 bits
        let max_bytes = [0xffu8; 40];
        let max_str = encode_tag40_base36(&max_bytes);
        assert_eq!(max_str.len(), 65);
        assert_eq!(decode_tag40_base36_unchecked(&max_str).unwrap(), max_bytes);
        let overflow = format!("ft1{}", "z".repeat(62));
        assert!(decode_tag40_base36_unchecked(&overflow).is_err());
    }
}
