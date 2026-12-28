//! Dual-format JSON byte serializers/deserializers (`"0x..."` lowercase hex string on JSON
//! serialization; accepts BOTH `"0x..."` hex strings AND legacy `[u8, ...]` integer arrays on
//! JSON deserialization) while preserving exact raw binary serialization for non-human-readable
//! codecs (`bincode`/`postcard`).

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

// ============================================================================
// Top-level convenience functions (also used by submodules below)
// ============================================================================

pub fn serialize_bytes<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if !serializer.is_human_readable() {
        return bytes.serialize(serializer);
    }
    serializer.serialize_str(&encode_0x_hex(bytes))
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

pub fn serialize_fixed<const N: usize, S>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    [u8; N]: Serialize,
{
    if !serializer.is_human_readable() {
        return bytes.serialize(serializer);
    }
    serializer.serialize_str(&encode_0x_hex(bytes))
}

pub fn deserialize_fixed<'de, const N: usize, D>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
    [u8; N]: Deserialize<'de>,
{
    if !deserializer.is_human_readable() {
        return <[u8; N]>::deserialize(deserializer);
    }
    let raw = deserialize_bytes(deserializer)?;
    raw.try_into()
        .map_err(|v: Vec<u8>| de::Error::custom(format!("expected {N} bytes, got {}", v.len())))
}

pub fn serialize_bytes32<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_fixed(bytes, serializer)
}

pub fn deserialize_bytes32<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_fixed::<32, D>(deserializer)
}

pub fn serialize_opt_bytes32<S>(
    bytes: &Option<[u8; 32]>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if !serializer.is_human_readable() {
        return bytes.serialize(serializer);
    }
    match bytes {
        Some(b) => serializer.serialize_some(&encode_0x_hex(b)),
        None => serializer.serialize_none(),
    }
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
            let arr: [u8; 32] = out.try_into().map_err(|b: Vec<u8>| {
                de::Error::custom(format!("expected 32 bytes, got {}", b.len()))
            })?;
            Ok(Some(arr))
        }
    }
    deserializer.deserialize_option(OptBytes32Visitor)
}

pub fn serialize_vec_bytes<S>(items: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if !serializer.is_human_readable() {
        return items.serialize(serializer);
    }
    let mut seq = serializer.serialize_seq(Some(items.len()))?;
    for item in items {
        seq.serialize_element(&encode_0x_hex(item))?;
    }
    seq.end()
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

// ============================================================================
// `#[serde(with = "fort_crypto::hex_serde::<mod>")]` submodules
// ============================================================================

pub mod bytes {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        deserialize_bytes(d)
    }
}

pub mod opt_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return v.serialize(s);
        }
        match v {
            Some(b) => s.serialize_some(&encode_0x_hex(b)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        if !d.is_human_readable() {
            return Option::<Vec<u8>>::deserialize(d);
        }
        #[derive(Deserialize)]
        struct Wrap(#[serde(deserialize_with = "deserialize_bytes")] Vec<u8>);
        Ok(Option::<Wrap>::deserialize(d)?.map(|w| w.0))
    }
}

pub mod bytes4 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; 4], s: S) -> Result<S::Ok, S::Error> {
        serialize_fixed(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 4], D::Error> {
        deserialize_fixed::<4, D>(d)
    }
}

pub mod bytes8 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; 8], s: S) -> Result<S::Ok, S::Error> {
        serialize_fixed(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 8], D::Error> {
        deserialize_fixed::<8, D>(d)
    }
}

pub mod bytes32 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        serialize_bytes32(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        deserialize_bytes32(d)
    }
}

pub mod opt_bytes32 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        serialize_opt_bytes32(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        deserialize_opt_bytes32(d)
    }
}

pub mod vec_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        serialize_vec_bytes(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        deserialize_vec_bytes(d)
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
        struct Item(#[serde(deserialize_with = "deserialize_bytes32")] [u8; 32]);
        let items = Vec::<Item>::deserialize(d)?;
        Ok(items.into_iter().map(|i| i.0).collect())
    }
}

pub mod vec_bytes8 {
    use super::*;
    pub fn serialize<S: Serializer>(items: &[[u8; 8]], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return items.serialize(s);
        }
        let mut seq = s.serialize_seq(Some(items.len()))?;
        for item in items {
            seq.serialize_element(&encode_0x_hex(item))?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 8]>, D::Error> {
        if !d.is_human_readable() {
            return Vec::<[u8; 8]>::deserialize(d);
        }
        #[derive(Deserialize)]
        struct Item(#[serde(deserialize_with = "bytes8::deserialize")] [u8; 8]);
        let items = Vec::<Item>::deserialize(d)?;
        Ok(items.into_iter().map(|i| i.0).collect())
    }
}

pub mod array10_bytes32 {
    use super::*;
    pub fn serialize<S: Serializer>(items: &[[u8; 32]; 10], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return items.serialize(s);
        }
        let mut seq = s.serialize_seq(Some(10))?;
        for item in items {
            seq.serialize_element(&encode_0x_hex(item))?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[[u8; 32]; 10], D::Error> {
        if !d.is_human_readable() {
            return <[[u8; 32]; 10]>::deserialize(d);
        }
        let v = vec_bytes32::deserialize(d)?;
        v.try_into().map_err(|bad: Vec<[u8; 32]>| {
            de::Error::custom(format!("expected 10 32-byte hashes, got {}", bad.len()))
        })
    }
}

pub mod merkle_siblings {
    use super::*;
    pub fn serialize<S: Serializer>(items: &[(bool, [u8; 32])], s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return items.serialize(s);
        }
        let mut seq = s.serialize_seq(Some(items.len()))?;
        for (is_right, hash) in items {
            seq.serialize_element(&(*is_right, encode_0x_hex(hash)))?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(bool, [u8; 32])>, D::Error> {
        if !d.is_human_readable() {
            return Vec::<(bool, [u8; 32])>::deserialize(d);
        }
        #[derive(Deserialize)]
        struct Sib(bool, #[serde(deserialize_with = "deserialize_bytes32")] [u8; 32]);
        let items = Vec::<Sib>::deserialize(d)?;
        Ok(items.into_iter().map(|s| (s.0, s.1)).collect())
    }
}


