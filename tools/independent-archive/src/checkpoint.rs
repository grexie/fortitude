//! Private prover scratch only. A partial receipt is never a wallet artifact.
//! Each resume uses the same execution and verifies the saved STARK before extending it.
//! The final verifier is identical to the one-shot path.
use super::*;
use crate::local::Runner;
use fort_crypto::sha3_256;
use risc0_zkvm::{
    ApiClient, Asset, AssetRequest, ExitCode, ProverOpts, ReceiptClaim, SegmentReceipt,
    SuccinctReceipt, VerifierContext,
};
use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    time::Instant,
};

type Prefix = SuccinctReceipt<ReceiptClaim>;
const LIMIT: usize = 4 << 20;
fn codec() -> impl Options {
    bounded(LIMIT)
}
fn bounded(max: usize) -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(max as u64)
        .reject_trailing_bytes()
}
fn inline<T: serde::Serialize>(value: &T) -> Result<Asset> {
    Ok(Asset::Inline(codec().serialize(value)?.into()))
}
fn save<T: serde::Serialize>(dir: &Path, name: &str, value: &T) -> Result<()> {
    let path = dir.join(name);
    let tmp = dir.join(format!(
        "{}.{}.tmp",
        name,
        hex::encode(fort_crypto::random_bytes::<12>()?)
    ));
    let data = bounded(if name == "manifest" {
        MAX_MANIFEST
    } else {
        LIMIT
    })
    .serialize(value)?;
    let mut f = File::options().write(true).create_new(true).open(&tmp)?;
    f.write_all(&data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn load<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Result<Option<T>> {
    let p = dir.join(name);
    if !p.try_exists()? {
        return Ok(None);
    }
    let max = if name == "manifest" {
        MAX_MANIFEST
    } else {
        LIMIT
    };
    let meta = fs::symlink_metadata(&p)?;
    ensure!(meta.is_file() && meta.len() <= max as u64);
    let mut buf = Vec::new();
    File::open(p)?.take(max as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() == meta.len() as usize);
    Ok(Some(bounded(max).deserialize(&buf)?))
}
// A fresh execution may have different intermediate machine states.
// Persist the exact public execution once, including the ordering and hashes
// of its segments. A single atomic manifest commits the complete spool.
const MAX_MANIFEST: usize = 32 << 20;
// Separate from the retained archive. Larger scratch space must be opted into.
fn spool_limit() -> Result<u64> {
    let gib = match std::env::var("FORT_PROVER_SPOOL_GIB") {
        Ok(s) => s.parse::<u64>()?,
        Err(std::env::VarError::NotPresent) => 4,
        Err(e) => return Err(e.into()),
    };
    ensure!((1..=32).contains(&gib));
    Ok(gib << 30)
}
const PART_CAP: u32 = 8 << 20;
const PARTS: usize = 1 << 19;
#[derive(serde::Serialize, serde::Deserialize)]
struct Tape {
    image: Hash,
    journal: Hash,
    cycles: u64,
    parts: Vec<(u32, u32, Hash)>,
}
// Changing the split changes the execution tape. Keep existing 2^17
// checkpoints readable, and never use their prefixes with a new tape.
fn spool_name(po2: u32, id: risc0_zkvm::Digest, journal: Hash) -> String {
    let suffix = if po2 == 17 {
        String::new()
    } else {
        format!("-p{po2}")
    };
    format!("fort-r0-v2{suffix}-{id}-{}", hex::encode(journal))
}

#[test]
fn spool_names_preserve_previous_work_and_isolate_splits() {
    let id = risc0_zkvm::Digest::from([7u8; 32]);
    let j = [5; 32];
    assert_eq!(
        spool_name(17, id, j),
        format!("fort-r0-v2-{id}-{}", hex::encode(j))
    );
    let distinct = (17..=20)
        .map(|s| spool_name(s, id, j))
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(distinct.len(), 4);
    assert_ne!(spool_name(18, id, j), spool_name(18, id, [4; 32]));
}

impl Runner {
    fn tape(&self, p: &Prepared, dir: &Path) -> Result<(Tape, File)> {
        let cap = spool_limit()?;
        let path = dir.join("execution");
        if let Some(index) = load::<Tape>(dir, "manifest")? {
            ensure!(index.image == <[u8; 32]>::from(self.id) && index.journal == p.journal);
            ensure!((1..=PARTS).contains(&index.parts.len()));
            let mut bytes = 0u64;
            let mut cycles = 0u64;
            for &(len, c, _) in &index.parts {
                ensure!((1..=PART_CAP).contains(&len));
                bytes += len as u64;
                cycles += c as u64;
            }
            let meta = fs::symlink_metadata(&path)?;
            ensure!(
                meta.is_file() && bytes <= cap && bytes == meta.len() && cycles == index.cycles
            );
            return Ok((index, File::open(path)?));
        }
        ensure!(
            !dir.join("prefix").try_exists()? && !dir.join("segment").try_exists()?,
            "missing work manifest"
        );
        let tmp = dir.join(format!(
            "{}.tmp",
            hex::encode(fort_crypto::random_bytes::<12>()?)
        ));
        let mut tape = File::options().write(true).create_new(true).open(&tmp)?;
        struct Uncommitted(std::path::PathBuf);
        impl Drop for Uncommitted {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let pending = Uncommitted(tmp.clone());
        let mut parts = vec![];
        let mut bytes = 0u64;
        let api = ApiClient::new_sub_process(&self.path)?;
        let session = api.execute(
            &self.env(p)?,
            Asset::Inline(self.elf.clone().into()),
            AssetRequest::Inline,
            |info, segment| {
                let data = segment.as_bytes()?;
                let len = u32::try_from(data.len())?;
                bytes += len as u64;
                ensure!(
                    (1..=PART_CAP).contains(&len) && parts.len() < PARTS && bytes <= cap,
                    "prover scratch limit exceeded"
                );
                tape.write_all(&data)?;
                parts.push((len, info.cycles, sha3_256(&data)));
                Ok(())
            },
        )?;
        ensure!(session.exit_code == ExitCode::Halted(0) && session.journal.bytes == p.journal);
        ensure!(!parts.is_empty() && parts.len() == session.segments.len());
        tape.sync_all()?;
        drop(tape);
        fs::rename(tmp, &path)?;
        drop(pending);
        let index = Tape {
            image: self.id.into(),
            journal: p.journal,
            cycles: session.cycles(),
            parts,
        };
        save(dir, "manifest", &index)?;
        eprintln!(
            "execution segments={} cycles={} scratch_bytes={bytes}",
            index.parts.len(),
            index.cycles
        );
        Ok((index, File::open(path)?))
    }

    /// Single writer in a local private scratch directory. Limit the number
    /// of *additional* proven segments. A zero limit checks existing progress.
    pub fn resume(&self, p: &Prepared, work: &Path, limit: usize) -> Result<Option<Receipt>> {
        let name = spool_name(self.segment_po2, self.id, p.journal);
        let dir = work.canonicalize()?.join(name);
        if !dir.try_exists()? {
            fs::create_dir(&dir)?;
        }
        ensure!(fs::symlink_metadata(&dir)?.is_dir());
        let (index, mut tape) = self.tape(p, &dir)?;
        let run = sha3_256(&bounded(MAX_MANIFEST).serialize(&index)?);
        let count = index.parts.len();
        let cycles = index.cycles;
        let saved: Option<(Hash, usize, Prefix)> = load(&dir, "prefix")?;
        let (skip, mut prefix) = if let Some((stamp, n, receipt)) = saved {
            ensure!(run == stamp && (1..=count).contains(&n));
            receipt.verify_integrity()?;
            (n, Some(receipt))
        } else {
            (0, None)
        };
        let mut done = skip;
        let opts = ProverOpts::succinct();
        let ctx = VerifierContext::default();
        let offset: u64 = index.parts[..skip].iter().map(|p| p.0 as u64).sum();
        tape.seek(SeekFrom::Start(offset))?;
        for (i, &(len, user_cycles, hash)) in index.parts.iter().enumerate().skip(skip).take(limit)
        {
            let mut data = vec![0u8; len as usize];
            tape.read_exact(&mut data)?;
            ensure!(sha3_256(&data) == hash, "inconsistent execution segment");
            let segment = Asset::Inline(data.into());
            let t = Instant::now();
            let saved: Option<(Hash, SegmentReceipt)> = load(&dir, "segment")?;
            let saved = if let Some((stamp, r)) = saved {
                ensure!(stamp == run);
                Some(r)
            } else {
                None
            };
            let part = if let Some(r) = saved.filter(|r| r.index as usize == i) {
                r.verify_integrity_with_context(&ctx)?;
                r
            } else {
                let r = ApiClient::new_sub_process(&self.path)?.prove_segment(
                    &opts,
                    segment,
                    AssetRequest::Inline,
                )?;
                ensure!(r.index as usize == i);
                r.verify_integrity_with_context(&ctx)?;
                save(&dir, "segment", &(run, &r))?;
                r
            };
            eprintln!(
                "verified segment={i} cycles={} bytes={} ms={}",
                user_cycles,
                codec().serialized_size(&part)?,
                t.elapsed().as_millis()
            );
            let lifted = ApiClient::new_sub_process(&self.path)?.lift(
                &opts,
                inline(&part)?,
                AssetRequest::Inline,
            )?;
            lifted.verify_integrity()?;
            let next = match prefix.take() {
                Some(left) => {
                    let joined = ApiClient::new_sub_process(&self.path)?.join(
                        &opts,
                        inline(&left)?,
                        inline(&lifted)?,
                        AssetRequest::Inline,
                    )?;
                    joined.verify_integrity()?;
                    joined
                }
                None => lifted,
            };
            done += 1;
            save(&dir, "prefix", &(run, done, &next))?;
            eprintln!(
                "verified prefix={done} bytes={} total_step_ms={}",
                codec().serialized_size(&next)?,
                t.elapsed().as_millis()
            );
            prefix = Some(next);
        }
        eprintln!("progress resumed={skip} completed={done} segments={count} cycles={cycles}");
        if done != count {
            return Ok(None);
        }
        let receipt = Receipt::new(
            InnerReceipt::Succinct(prefix.context("missing proof")?),
            p.journal.to_vec(),
        );
        check_seal(self.id, p.journal, &receipt)?;
        Ok(Some(receipt))
    }
}
