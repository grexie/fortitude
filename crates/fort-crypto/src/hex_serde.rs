//! Dual-format JSON byte deserializers (`"0x..."` hex string OR legacy `[u8, ...]` integer array)
//! that preserve standard binary serialization for non-human-readable codecs (`bincode`/`postcard`).

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;

fn decode_hex_str(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(trimmed).map_err(|e| format!("invalid hex byte string: {e}"))
}

pub fn deserialize_bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Vec::<u8>::deserialize(deserializer);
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
    deserializer.deserialize_any(BytesVisitor)
}

pub fn deserialize_bytes32<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return <[u8; 32]>::deserialize(deserializer);
    }
    let raw = deserialize_bytes(deserializer)?;
    raw.try_into()
        .map_err(|v: Vec<u8>| de::Error::custom(format!("expected 32 bytes, got {}", v.len())))
}

pub fn deserialize_opt_bytes32<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Option::<[u8; 32]>::deserialize(deserializer);
    }
    struct OptBytes32Visitor;
    impl<'de> Visitor<'de> for OptBytes32Visitor {
        type Value = Option<[u8; 32]>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("null, a 32-byte 0x hex string, or a 32-element byte array")
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            deserialize_bytes32(d).map(Some)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            let raw = decode_hex_str(v).map_err(E::custom)?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|b: Vec<u8>| E::custom(format!("expected 32 bytes, got {}", b.len())))?;
            Ok(Some(arr))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(32);
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            let arr: [u8; 32] = out
                .try_into()
                .map_err(|b: Vec<u8>| de::Error::custom(format!("expected 32 bytes, got {}", b.len())))?;
            Ok(Some(arr))
        }
    }
    deserializer.deserialize_option(OptBytes32Visitor)
}

pub fn deserialize_vec_bytes<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Vec::<Vec<u8>>::deserialize(deserializer);
    }
    #[derive(Deserialize)]
    struct Item(#[serde(deserialize_with = "deserialize_bytes")] Vec<u8>);
    let items = Vec::<Item>::deserialize(deserializer)?;
    Ok(items.into_iter().map(|i| i.0).collect())
}
