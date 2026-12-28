//! Dual-format JSON byte serializers/deserializers for `fort-zk` (`"0x..."` hex on JSON
//! serialization; accepts BOTH `"0x..."` hex and legacy `[u8, ...]` integer arrays on JSON
//! deserialization; raw binary unchanged for `postcard`/`bincode`).

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

fn decode_hex_str(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(trimmed).map_err(|e| format!("invalid hex byte string: {e}"))
}

fn encode_0x_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub mod bytes {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return v.serialize(s);
        }
        s.serialize_str(&encode_0x_hex(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if !d.is_human_readable() {
            return Vec::<u8>::deserialize(d);
        }
        struct BytesVisitor;
        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a 0x-prefixed hex string or byte array")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                decode_hex_str(v).map_err(E::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_any(BytesVisitor)
    }
}

pub mod bytes32 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return v.serialize(s);
        }
        s.serialize_str(&encode_0x_hex(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        if !d.is_human_readable() {
            return <[u8; 32]>::deserialize(d);
        }
        let raw = bytes::deserialize(d)?;
        raw.try_into()
            .map_err(|v: Vec<u8>| de::Error::custom(format!("expected 32 bytes, got {}", v.len())))
    }
}

pub mod vec_bytes32 {
    use super::*;
    pub fn serialize<S: Serializer>(items: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return items.serialize(s);
        }
        let mut seq = s.serialize_seq(Some(items.len()))?;
        for item in items {
            seq.serialize_element(&encode_0x_hex(item))?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        if !d.is_human_readable() {
            return Vec::<[u8; 32]>::deserialize(d);
        }
        #[derive(Deserialize)]
        struct Item(#[serde(deserialize_with = "bytes32::deserialize")] [u8; 32]);
        let items = Vec::<Item>::deserialize(d)?;
        Ok(items.into_iter().map(|i| i.0).collect())
    }
}
