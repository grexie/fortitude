use crate::pq::sha3_256;
use anyhow::{anyhow, Context, Result};
use bech32::{Bech32m, Hrp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

pub const FORT_ADDRESS_HRP: &str = "fort";
const ADDR_DOMAIN_SEP: &[u8] = b"fort:addr:v1:";
const CONTRACT_DOMAIN_SEP: &[u8] = b"fort:contract:v1:";

/// 32-byte quantum-resistant Fortitude address (`SHA3-256(domain_sep || pubkey)[0..32]`),
/// displayed with Bech32m prefix `fort1...`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 32]);

impl Address {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Derives a 32-byte address from a post-quantum public key using SHA3-256.
    pub fn from_pubkey(pubkey: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(ADDR_DOMAIN_SEP.len() + pubkey.len());
        buf.extend_from_slice(ADDR_DOMAIN_SEP);
        buf.extend_from_slice(pubkey);
        Self(sha3_256(&buf))
    }

    /// Deterministically derives a contract address from deployer commitment/tag + salt + code hash.
    pub fn derive_contract(deployer_tag: &[u8; 32], salt: &[u8; 32], code_hash: &[u8; 32]) -> Self {
        let mut buf = Vec::with_capacity(CONTRACT_DOMAIN_SEP.len() + 96);
        buf.extend_from_slice(CONTRACT_DOMAIN_SEP);
        buf.extend_from_slice(deployer_tag);
        buf.extend_from_slice(salt);
        buf.extend_from_slice(code_hash);
        Self(sha3_256(&buf))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_bech32m(&self) -> String {
        let hrp = Hrp::parse_unchecked(FORT_ADDRESS_HRP);
        bech32::encode::<Bech32m>(hrp, &self.0).expect("bech32m encode of 32 bytes never fails")
    }

    pub fn from_bech32m(s: &str) -> Result<Self> {
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(s)
            .context("invalid bech32m address")?;
        if checked.hrp().as_str() != FORT_ADDRESS_HRP {
            return Err(anyhow!(
                "unexpected address HRP '{}', expected '{}'",
                checked.hrp().as_str(),
                FORT_ADDRESS_HRP
            ));
        }
        let data: Vec<u8> = checked.byte_iter().collect();
        let arr: [u8; 32] = data
            .try_into()
            .map_err(|v: Vec<u8>| anyhow!("expected 32 address bytes, got {}", v.len()))?;
        let addr = Self(arr);
        if addr.to_bech32m() != s {
            return Err(anyhow!("non-canonical bech32m address encoding"));
        }
        Ok(addr)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let trimmed = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(trimmed).context("invalid hex address")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|v: Vec<u8>| anyhow!("expected 32 bytes, got {}", v.len()))?;
        Ok(Self(arr))
    }

    /// Parses either `fort1...` Bech32m or 64-char hex (`0x...`).
    pub fn parse(s: &str) -> Result<Self> {
        if s.starts_with("fort1") {
            Self::from_bech32m(s)
        } else {
            Self::from_hex(s)
        }
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.to_bech32m())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32m())
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_bech32m())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Address::parse(&s).map_err(serde::de::Error::custom)
    }
}
