//! Lossless cold storage for finalized SQLite history. Each mounted root gets
//! one of ten fragments. A shared store costs the same for any number of readers.
//! The canonical FIP-108 segment format, S3 mirror and pruning rules are unchanged.
use crate::{cauchy_decode_6_10, cauchy_encode_6_10, packed, Block};
use anyhow::{ensure, Context, Result};
use fort_state::provider::HistoryTier;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

pub struct ShardedHistory {
    roots: [PathBuf; 10],
    chain: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    bytes: usize,
    packet: String,
    hashes: [String; 10],
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn read(path: &Path, len: usize, hash: &str) -> Result<Vec<u8>> {
    ensure!(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "bad shard id"
    );
    let path = path.join(hash);
    let info = path.symlink_metadata()?;
    ensure!(
        info.is_file() && info.len() == len as u64,
        "unexpected shard"
    );
    let mut part = Vec::with_capacity(len);
    File::open(&path)?
        .take(len as u64 + 1)
        .read_to_end(&mut part)?;
    ensure!(part.len() == len && digest(&part) == hash, "damaged shard");
    Ok(part)
}

// Immutable, no clobber. A crash before the SQL transaction can leave an
// unreferenced file. It cannot replace data belonging to another reader.
pub(crate) fn publish(root: &Path, part: &[u8], hash: &str) -> Result<()> {
    let dst = root.join(hash);
    if !dst.try_exists()? {
        let nonce = hex::encode(fort_crypto::random_bytes::<16>()?);
        let tmp = root.join(format!(".pending-{nonce}"));
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let result = (|| -> Result<()> {
            f.write_all(part)?;
            f.sync_all()?;
            match fs::hard_link(&tmp, &dst) {
                Ok(()) => (),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
            Ok(())
        })();
        let cleanup = fs::remove_file(tmp);
        result?;
        cleanup?;
    }
    File::open(root)?.sync_all()?;
    // Re-read every shard, including those another writer published.
    read(root, part.len(), hash)?;
    Ok(())
}

impl ShardedHistory {
    pub fn new(chain: u64, roots: Vec<PathBuf>) -> Result<Self> {
        ensure!(roots.len() == 10, "need ten ordered history roots");
        let mut paths = Vec::new();
        for root in roots {
            ensure!(root.is_absolute() && root.is_dir(), "missing history mount");
            let path = root.canonicalize()?;
            ensure!(!paths.contains(&path), "duplicate history mount");
            paths.push(path);
        }
        Ok(Self {
            chain,
            roots: paths.try_into().unwrap(),
        })
    }
}

/// Read-only RPCs can use the same lossless frame in one SQLite BLOB,
/// with no separate mount and no dependency on another reader.
pub struct InlineHistory(pub u64);

impl HistoryTier for InlineHistory {
    fn id(&self) -> String {
        format!("packed-v1/{}", self.0)
    }

    fn encode(&self, height: u64, json: &str) -> Result<Vec<u8>> {
        let block: Block = serde_json::from_str(json)?;
        ensure!(
            block.header.chain_id == self.0 && block.header.height == height,
            "misplaced block"
        );
        let mut packet = packed::encode_archive(block)?;
        packet.extend_from_slice(&Sha256::digest(&packet));
        Ok(packet)
    }

    fn decode(&self, height: u64, bytes: &[u8]) -> Result<String> {
        ensure!(
            (44..=packed::ARCHIVE_LIMIT + 32).contains(&bytes.len()),
            "invalid block size"
        );
        let (packet, hash) = bytes.split_at(bytes.len() - 32);
        ensure!(
            Sha256::digest(packet).as_slice() == hash,
            "packed history digest mismatch"
        );
        let block = packed::decode_archive(packet)?;
        ensure!(
            block.header.chain_id == self.0 && block.header.height == height,
            "misplaced block"
        );
        Ok(serde_json::to_string(&block)?)
    }
}

impl HistoryTier for ShardedHistory {
    fn id(&self) -> String {
        format!("sharded-v1/{}", self.chain)
    }

    fn encode(&self, height: u64, json: &str) -> Result<Vec<u8>> {
        let block: Block = serde_json::from_str(json)?;
        ensure!(
            block.header.chain_id == self.chain && block.header.height == height,
            "misplaced block"
        );
        let wire = packed::encode_archive(block)?;
        let len = wire.len().div_ceil(6);
        let mut padded = wire.clone();
        padded.resize(len * 6, 0);
        let data = std::array::from_fn(|i| padded[i * len..(i + 1) * len].to_vec());
        let parts = cauchy_encode_6_10(&data);
        let hashes = std::array::from_fn(|i| digest(&parts[i]));
        for i in 0..10 {
            publish(&self.roots[i], &parts[i], &hashes[i])?;
        }
        Ok(serde_json::to_vec(&Record {
            bytes: wire.len(),
            packet: digest(&wire),
            hashes,
        })?)
    }

    fn decode(&self, height: u64, record: &[u8]) -> Result<String> {
        ensure!(record.len() < 1024, "invalid history pointer");
        let r: Record = serde_json::from_slice(record)?;
        ensure!(
            (12..=packed::ARCHIVE_LIMIT).contains(&r.bytes),
            "invalid packet length"
        );
        let len = r.bytes.div_ceil(6);
        let mut available = Vec::new();
        for (i, hash) in r.hashes.iter().enumerate() {
            if let Ok(part) = read(&self.roots[i], len, hash) {
                available.push((i, part));
                if available.len() == 6 {
                    break;
                }
            }
        }
        ensure!(
            available.len() == 6,
            "fewer than six intact history shards at {height}"
        );
        let mut bytes = if available[5].0 == 5 {
            available
                .into_iter()
                .flat_map(|(_, part)| part)
                .collect::<Vec<_>>()
        } else {
            cauchy_decode_6_10(&available)?.concat()
        };
        bytes.truncate(r.bytes);
        ensure!(digest(&bytes) == r.packet, "history packet digest mismatch");
        let block = packed::decode_archive(&bytes).context("invalid history packet")?;
        ensure!(
            block.header.chain_id == self.chain && block.header.height == height,
            "incorrect history placement"
        );
        Ok(serde_json::to_string(&block)?)
    }
}
