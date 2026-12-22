//! Read-through history cache for a trusted, separately mounted immutable archive.
//! Import a head from an authenticated checkpoint channel. A computed storage head
//! is NOT by itself a consensus certificate. No pruning or network activation.
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
};

const MAX_FRAME: usize = crate::packed::ARCHIVE_LIMIT;
const MAX_ENTRIES: usize = 16;
const POINTER: usize = 36;
const BRANCH: usize = 8 + 2 * POINTER;
const MAGIC: &[u8; 8] = b"FORTIX01";
const HEAD_BYTES: usize = 8 + 8 + 32 + 8 + 64 * POINTER;
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Ref {
    hash: [u8; 32],
    len: u32,
}
impl Ref {
    fn encode(&self, dst: &mut Vec<u8>) {
        dst.extend(self.hash);
        dst.extend(self.len.to_le_bytes())
    }
    fn parse(src: &[u8]) -> Self {
        Self {
            hash: src[..32].try_into().unwrap(),
            len: u32::from_le_bytes(src[32..].try_into().unwrap()),
        }
    }
}
/// One fixed-size frontier covers all u64 heights. Each carry appends an
/// immutable index node. Prior roots remain independently readable.
#[derive(Clone)]
pub struct ArchiveHead {
    chain: u64,
    genesis: [u8; 32],
    height: u64,
    peaks: [Ref; 64],
}
impl ArchiveHead {
    pub fn new(chain: u64, genesis: [u8; 32]) -> Self {
        Self {
            chain,
            genesis,
            height: 0,
            peaks: [Ref::default(); 64],
        }
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = b"FORTHD01".to_vec();
        b.extend(self.chain.to_le_bytes());
        b.extend(self.genesis);
        b.extend(self.height.to_le_bytes());
        for entry in self.peaks {
            entry.encode(&mut b)
        }
        b
    }
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
    /// 'expected' is independently pinned, never derived from the same untrusted input.
    pub fn open(
        chain: u64,
        genesis: [u8; 32],
        height: u64,
        expected: [u8; 32],
        raw: &[u8],
    ) -> Result<Self> {
        ensure!(
            raw.len() == HEAD_BYTES
                && raw.starts_with(b"FORTHD01")
                && Sha256::digest(raw)[..] == expected,
            "untrusted archive head"
        );
        let mut head = Self::new(chain, genesis);
        head.height = height;
        for (i, r) in raw[56..].chunks_exact(POINTER).enumerate() {
            let p = Ref::parse(r);
            if (height >> i) & 1 == 0 {
                ensure!(p == Ref::default())
            } else if i > 0 {
                ensure!(p.len as usize == BRANCH)
            } else {
                ensure!((1..=MAX_FRAME).contains(&(p.len as usize)))
            }
            head.peaks[i] = p;
        }
        ensure!(
            head.encode() == raw,
            "wrong archive chain, genesis or height"
        );
        Ok(head)
    }
    /// Source must verify the chain and exact candidate before invoking this storage operation.
    pub fn append_verified(&mut self, dir: &Path, height: u64, frame: &[u8]) -> Result<()> {
        ensure!(
            self.height.checked_add(1) == Some(height),
            "non-contiguous history"
        );
        ensure!(
            (1..=MAX_FRAME).contains(&frame.len()),
            "archive frame length"
        );
        ensure!(dir.is_absolute() && dir.is_dir(), "missing archive mount");
        let mut peaks = self.peaks;
        let mut carry = store(dir, frame)?;
        for peak in &mut peaks {
            if peak.len == 0 {
                *peak = carry;
                break;
            }
            let mut node = MAGIC.to_vec();
            peak.encode(&mut node);
            carry.encode(&mut node);
            carry = store(dir, &node)?;
            *peak = Ref::default();
        }
        // A failed write or readback has never advanced the trusted head.
        self.peaks = peaks;
        self.height = height;
        Ok(())
    }
}
// Keep the index and leaves distributed across 4,096 hash buckets.
// The trusted mount is immutable to readers. One publisher creates buckets.
fn bucket(root: &Path, key: &str, writing: bool) -> Result<PathBuf> {
    let dir = root.join(&key[..3]);
    if writing {
        match std::fs::create_dir(&dir) {
            Ok(()) => std::fs::File::open(root)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(dir.symlink_metadata()?.is_dir(), "invalid archive bucket");
    Ok(dir)
}
fn store(dir: &Path, data: &[u8]) -> Result<Ref> {
    let hash: [u8; 32] = Sha256::digest(data).into();
    let key = hex::encode(hash);
    crate::history::publish(&bucket(dir, &key, true)?, data, &key)?;
    Ok(Ref {
        hash,
        len: data.len() as u32,
    })
}
fn load(dir: &Path, r: Ref, max: usize) -> Result<Vec<u8>> {
    let n = r.len as usize;
    ensure!(n > 0 && n <= max, "archive frame limit");
    let key = hex::encode(r.hash);
    crate::history::read(&bucket(dir, &key, false)?, n, &key)
}
/// Local history is memory only. One fixed head and at most 16 records.
/// No per-height index on local disk. One in-flight response is separate.
pub struct BoundedReader {
    head: ArchiveHead,
    dir: PathBuf,
    cap: usize,
    used: usize,
    cache: VecDeque<(u64, Box<[u8]>)>,
}
impl BoundedReader {
    pub fn new(head: ArchiveHead, dir: PathBuf, cap: usize) -> Result<Self> {
        ensure!(
            dir.is_absolute() && dir.is_dir(),
            "expected mounted history"
        );
        ensure!(cap <= 256 * 1024 * 1024, "cache exceeds 256 MiB");
        Ok(Self {
            head,
            dir,
            cap,
            used: 0,
            cache: VecDeque::with_capacity(MAX_ENTRIES),
        })
    }
    pub fn cached_bytes(&self) -> usize {
        self.used
    }
    pub fn cached_count(&self) -> usize {
        self.cache.len()
    }
    /// Verify the new tree is an append-only extension before changing caches.
    /// Both heads still require independent pinning and chain validation.
    pub fn advance(&mut self, head: ArchiveHead) -> Result<()> {
        ensure!(
            head.chain == self.head.chain
                && head.genesis == self.head.genesis
                && head.height > self.head.height
        );
        // Above the highest changed bit, both forests have identical complete
        // peaks. Below it the old suffix is a prefix of one new complete peak.
        let changed = 63 - (self.head.height ^ head.height).leading_zeros() as usize;
        ensure!(
            head.peaks[changed + 1..] == self.head.peaks[changed + 1..],
            "rewritten archive prefix"
        );
        let mut ptr = head.peaks[changed];
        for depth in (0..changed).rev() {
            if self.head.height & ((1u64 << (depth + 1)) - 1) == 0 {
                break;
            }
            let b = load(&self.dir, ptr, BRANCH)?;
            ensure!(
                b.len() == BRANCH && b.starts_with(MAGIC),
                "invalid extension"
            );
            let left = Ref::parse(&b[8..8 + POINTER]);
            if self.head.height & (1u64 << depth) != 0 {
                ensure!(left == self.head.peaks[depth], "rewritten archive suffix");
                ptr = Ref::parse(&b[8 + POINTER..]);
            } else {
                ptr = left;
            }
        }
        self.cache.clear();
        self.used = 0;
        self.head = head;
        Ok(())
    }
    pub fn get(&mut self, h: u64) -> Result<Vec<u8>> {
        ensure!(h > 0 && h <= self.head.height, "outside archive");
        if let Some(pos) = self.cache.iter().position(|entry| entry.0 == h) {
            let entry = self.cache.remove(pos).context("invalid cache entry")?;
            let bytes = entry.1.to_vec();
            self.cache.push_back(entry);
            return Ok(bytes);
        }
        let mut pos = h - 1;
        let (mut depth, mut ptr) = (0..64)
            .rev()
            .find_map(|d| {
                let p = self.head.peaks[d];
                if p.len == 0 {
                    return None;
                }
                let width = 1u64 << d;
                if pos < width {
                    Some((d, p))
                } else {
                    pos -= width;
                    None
                }
            })
            .context("no such peak")?;
        while depth > 0 {
            let b = load(&self.dir, ptr, BRANCH)?;
            ensure!(
                b.len() == BRANCH && b.starts_with(MAGIC),
                "index frame mismatch"
            );
            depth -= 1;
            let i = 8 + POINTER * (((pos >> depth) & 1) as usize);
            ptr = Ref::parse(&b[i..(i + POINTER)]);
        }
        let bytes = load(&self.dir, ptr, MAX_FRAME)?;
        if bytes.len() <= self.cap {
            while self.used + bytes.len() > self.cap || self.cache.len() >= MAX_ENTRIES {
                let old = self.cache.pop_front().context("invalid cache count")?;
                self.used -= old.1.len();
            }
            self.used += bytes.len();
            self.cache.push_back((h, bytes.clone().into_boxed_slice()));
        }
        Ok(bytes)
    }
}

/// Compare against the release's out-of-band history pins. Check quorum separately.
pub fn matches_export_pin(cert: &crate::FinalityCertificate) -> bool {
    cert.chain_id == 4080
        && cert.genesis_hash == crate::default_genesis_hash(4080)
        && crate::node::ARCHIVE_4080
            .iter()
            .any(|(h, d)| *h == cert.height && hex::encode(cert.block_hash) == *d)
        && crate::node::RECOVERY_MANIFESTS
            .iter()
            .any(|(h, d)| *h == cert.height && hex::encode(cert.manifest_hash) == *d)
}
