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
fn store(dir: &Path, data: &[u8]) -> Result<Ref> {
    let hash: [u8; 32] = Sha256::digest(data).into();
    crate::history::publish(dir, data, &hex::encode(hash))?;
    Ok(Ref {
        hash,
        len: data.len() as u32,
    })
}
fn load(dir: &Path, r: Ref, max: usize) -> Result<Vec<u8>> {
    let n = r.len as usize;
    ensure!(n > 0 && n <= max, "archive frame limit");
    crate::history::read(dir, n, &hex::encode(r.hash))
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
    /// Advance only to a trusted head verified against the prior chain. Drop the
    /// previous window to prevent any cross-head reuse on a branch change.
    pub fn advance(&mut self, head: ArchiveHead) -> Result<()> {
        ensure!(
            head.chain == self.head.chain
                && head.genesis == self.head.genesis
                && head.height > self.head.height
        );
        self.cache.clear();
        self.used = 0;
        self.head = head;
        Ok(())
    }
    pub fn get(&mut self, h: u64) -> Result<Vec<u8>> {
        ensure!(h > 0 && h <= self.head.height, "outside archive");
        if let Some((_, bytes)) = self.cache.iter().find(|entry| entry.0 == h) {
            return Ok(bytes.to_vec());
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
