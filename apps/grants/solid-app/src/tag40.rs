//! Contract-and-chain-bound 40-byte caller tags (`tag40`, `ft1...` Base36).
//!
//! Byte-for-byte mirror of `crates/fort-crypto/src/tag40.rs` (`FIP-4` / `FIP-115` / `FIP-116`).

use sha3::{Digest, Sha3_256};

pub const TAG40_DOMAIN_SEP: &[u8] = b"fort:tag40:v1:";
pub const TAG40_PREFIX: &str = "ft1";
pub const TAG40_BASE36_LEN: usize = 62;
pub const TAG40_STR_LEN: usize = 65;
#[allow(dead_code)]
pub const TAG40_BYTE_LEN: usize = 40;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

/// Computes the 8-byte contract-and-chain-bound FIPS 202 SHA3-256 checksum for a non-zero 32-byte `raw_tag`.
pub fn tag40_checksum(chain_id: u64, contract_addr: &[u8; 32], raw_tag: &[u8; 32]) -> [u8; 8] {
    let mut preimage = [0u8; 14 + 8 + 32 + 32];
    preimage[0..14].copy_from_slice(TAG40_DOMAIN_SEP);
    preimage[14..22].copy_from_slice(&chain_id.to_le_bytes());
    preimage[22..54].copy_from_slice(contract_addr);
    preimage[54..86].copy_from_slice(raw_tag);
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

/// Derives the canonical 40-byte `tag40` for `(raw_tag, chain_id, contract_addr)`.
/// Returns `[0u8; 40]` for the canonical zero sentinel `raw_tag == [0u8; 32]`.
pub fn derive_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: &[u8; 32]) -> [u8; 40] {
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
pub fn verify_tag40(tag40: &[u8; 40], chain_id: u64, contract_addr: &[u8; 32]) -> bool {
    let raw: &[u8; 32] = tag40[0..32].try_into().expect("32 bytes");
    if *raw == [0u8; 32] {
        return tag40[32..40] == [0u8; 8];
    }
    let expected = tag40_checksum(chain_id, contract_addr, raw);
    tag40[32..40] == expected
}

/// Strictly verifies a non-zero `tag40` for `(chain_id, contract_addr)`.
pub fn verify_tag40_nonzero(tag40: &[u8; 40], chain_id: u64, contract_addr: &[u8; 32]) -> bool {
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
pub fn decode_tag40_base36_unchecked(s: &str) -> Result<[u8; 40], String> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix(TAG40_PREFIX)
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or_else(|| format!("tag40 must start with '{TAG40_PREFIX}' prefix"))?;
    if body.len() != TAG40_BASE36_LEN {
        return Err(format!(
            "tag40 must be {TAG40_STR_LEN} characters ('{TAG40_PREFIX}' + {TAG40_BASE36_LEN} base36 chars), got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 40];
    for ch in body.bytes() {
        let digit: u32 = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'a'..=b'z' => (ch - b'a' + 10) as u32,
            b'A'..=b'Z' => (ch - b'A' + 10) as u32,
            _ => return Err(format!("invalid base36 character '{}' in tag40", ch as char)),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err("tag40 base36 value overflows 40 bytes (320 bits)".to_string());
        }
    }
    Ok(out)
}

/// Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chain_id, contract_addr)`.
pub fn decode_tag40_base36(
    s: &str,
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> Result<[u8; 40], String> {
    let bytes = decode_tag40_base36_unchecked(s)?;
    if !verify_tag40(&bytes, chain_id, contract_addr) {
        return Err(format!(
            "tag40 checksum mismatch: this tag is not designated for target contract on chain {chain_id}"
        ));
    }
    Ok(bytes)
}

/// Parses a `tag40` string (`ft1...` Base36 verified against `(chain_id, contract_addr)`,
/// 80-char hex verified against `(chain_id, contract_addr)`, or 64-char raw tag derived for
/// `(chain_id, contract_addr)`).
pub fn parse_tag40_for_contract(
    s: &str,
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> Result<[u8; 40], String> {
    let trimmed = s.trim();
    if trimmed.starts_with(TAG40_PREFIX) || trimmed.starts_with("FT1") {
        return decode_tag40_base36(trimmed, chain_id, contract_addr);
    }
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() == 80 {
        let mut out = [0u8; 40];
        hex::decode_to_slice(clean, &mut out).map_err(|e| format!("invalid tag40 hex: {e}"))?;
        if !verify_tag40(&out, chain_id, contract_addr) {
            return Err(format!(
                "tag40 hex checksum mismatch for target contract on chain {chain_id}"
            ));
        }
        return Ok(out);
    }
    if clean.len() == 64 {
        let mut raw = [0u8; 32];
        hex::decode_to_slice(clean, &mut raw).map_err(|e| format!("invalid raw tag hex: {e}"))?;
        return Ok(derive_tag40(raw, chain_id, contract_addr));
    }
    Err("expected 65-char ft1... tag40, 80-hex tag40, or 64-hex raw tag".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sponsor::decode_fort_address;

    #[test]
    fn tag40_matches_v094_ground_truth_vectors() {
        let dao_4314 =
            decode_fort_address("fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h")
                .unwrap();
        let advisory_4314 =
            decode_fort_address("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g")
                .unwrap();
        let investor_4314 =
            decode_fort_address("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu")
                .unwrap();

        // 1. 4314 DAO Authority vector
        let dao_auth_str = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
        let dao_auth = decode_tag40_base36(dao_auth_str, 4314, &dao_4314).unwrap();
        assert_eq!(encode_tag40_base36(&dao_auth), dao_auth_str);
        assert!(verify_tag40_nonzero(&dao_auth, 4314, &dao_4314));
        assert!(!verify_tag40(&dao_auth, 4314, &advisory_4314));
        assert!(!verify_tag40(&dao_auth, 4134, &dao_4314));

        // 2. 4314 GrexieAdvisoryPool admin vector
        let adv_raw: [u8; 32] =
            hex::decode("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b")
                .unwrap()
                .try_into()
                .unwrap();
        let adv_tag = derive_tag40(adv_raw, 4314, &advisory_4314);
        assert_eq!(
            encode_tag40_base36(&adv_tag),
            "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse"
        );
        assert!(decode_tag40_base36(
            "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse",
            4314,
            &investor_4314
        )
        .is_err());

        // 3. 4314 GrexieInvestorPool admin vector
        let inv_raw: [u8; 32] =
            hex::decode("6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a")
                .unwrap()
                .try_into()
                .unwrap();
        let inv_tag = derive_tag40(inv_raw, 4314, &investor_4314);
        assert_eq!(
            encode_tag40_base36(&inv_tag),
            "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc"
        );

        // Zero sentinel, malformed zero rejection, max value & overflow
        let z = derive_tag40([0u8; 32], 4314, &dao_4314);
        assert_eq!(z, [0u8; 40]);
        assert_eq!(encode_tag40_base36(&z), format!("ft1{}", "0".repeat(62)));
        assert!(verify_tag40(&z, 4314, &dao_4314));
        assert!(!verify_tag40_nonzero(&z, 4314, &dao_4314));
        let mut bad_zero = [0u8; 40];
        bad_zero[39] = 1;
        assert!(!verify_tag40(&bad_zero, 4314, &dao_4314));

        let max_bytes = [0xffu8; 40];
        let max_str = encode_tag40_base36(&max_bytes);
        assert_eq!(decode_tag40_base36_unchecked(&max_str).unwrap(), max_bytes);
        assert!(decode_tag40_base36_unchecked(&format!("ft1{}", "z".repeat(62))).is_err());
    }
}
