//! Slow sequential reference sealer. Use a fresh, private directory on a
//! dedicated disk. There is no automatic pruning or replacement of prior files.
mod possession;
mod trial;
use super::*;
pub use possession::Window;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Read, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};
pub use trial::{full_trial, repair_fixture, repair_padded};

fn file(root: &Path, name: &str) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(name))?)
}
fn read(f: &File, i: usize) -> Result<Node> {
    let mut n = [0; 32];
    f.read_exact_at(&mut n, (i as u64) * 32)?;
    Ok(n)
}
/// Batch sequential writes without ever exposing unwritten bytes as parents.
/// The active chunk is read from memory. Older chunks are already on the fd.
/// All previous-layer accesses still read their exact positional parent.
struct LabelWriter {
    file: File,
    first: usize,
    bytes: Vec<u8>,
}
impl LabelWriter {
    const LIMIT: usize = 1 << 20;
    fn new(file: File) -> Self {
        Self {
            file,
            first: 0,
            bytes: Vec::with_capacity(Self::LIMIT),
        }
    }
    fn parent(&self, index: usize) -> Result<Node> {
        if index < self.first {
            return read(&self.file, index);
        }
        let slot = (index - self.first)
            .checked_mul(32)
            .ok_or_else(|| anyhow::anyhow!("invalid index"))?;
        ensure!(slot < self.bytes.len(), "unwritten label parent");
        Ok(self.bytes[slot..slot + 32].try_into()?)
    }
    fn push(&mut self, label: Node) -> Result<()> {
        if self.bytes.len() == Self::LIMIT {
            self.file.write_all(&self.bytes)?;
            self.first += self.bytes.len() / 32;
            self.bytes.clear();
        }
        self.bytes.extend_from_slice(&label);
        Ok(())
    }
    fn finish(mut self) -> Result<File> {
        self.file.write_all(&self.bytes)?;
        self.file.sync_all()?;
        Ok(self.file)
    }
}
#[test]
fn label_batch_matches_positional_reads() -> Result<()> {
    let root = std::env::temp_dir().join(format!("fort-labels-{}", std::process::id()));
    std::fs::create_dir(&root)?;
    let _guard = tests::Scratch(root.clone());
    let mut out = LabelWriter::new(file(&root, "layer")?);
    let n = LabelWriter::LIMIT / 32 + 9;
    let value = |i: usize| {
        let mut v = [0; 32];
        v[..8].copy_from_slice(&(i as u64).to_le_bytes());
        v
    };
    for i in 0..n {
        assert!(out.parent(i).is_err());
        out.push(value(i))?;
        assert_eq!(out.parent(i)?, value(i));
        assert_eq!(out.parent(i / 2)?, value(i / 2));
    }
    let complete = out.finish()?;
    for i in 0..n {
        assert_eq!(read(&complete, i)?, value(i));
    }
    Ok(())
}
// Sequential readers share no file cursor and allocate at most 1 MiB each.
// Positional reads elsewhere (including simultaneous challenges) remain safe.
struct Scan<'a> {
    file: &'a File,
    buf: Vec<u8>,
    next: usize,
    end: usize,
    count: usize,
}
impl<'a> Scan<'a> {
    fn new(file: &'a File, count: usize) -> Self {
        Self {
            file,
            buf: vec![0; (count * 32).min(1 << 20)],
            next: 0,
            end: 0,
            count,
        }
    }
    fn node(&mut self) -> Result<Node> {
        ensure!(self.next < self.count, "scan exhausted");
        if self.next == self.end {
            let size = ((self.count - self.next) * 32).min(self.buf.len());
            self.file
                .read_exact_at(&mut self.buf[..size], (self.next * 32) as u64)?;
            self.end += size / 32;
        }
        let pos = self.next * 32 % self.buf.len();
        self.next += 1;
        Ok(self.buf[pos..pos + 32].try_into()?)
    }
}
fn finish(mut writer: BufWriter<File>) -> Result<File> {
    writer.flush()?;
    Ok(writer.into_inner().map_err(|e| e.into_error())?)
}
struct Tree(Vec<File>);
impl Tree {
    #[allow(deprecated)]
    fn build(
        root: &Path,
        name: &str,
        leaves: File,
        mut n: usize,
        arity: usize,
    ) -> Result<(Self, Node)> {
        let mut files = vec![leaves];
        while n > 1 {
            let prev = files.last().unwrap();
            prev.sync_all()?;
            let mut scan = Scan::new(prev, n);
            let mut next =
                BufWriter::with_capacity(1 << 20, file(root, &format!("{name}-{}", files.len()))?);
            for _ in (0..n).step_by(arity) {
                let p = if arity == 2 {
                    parent_d(scan.node()?, scan.node()?)
                } else {
                    let mut v = [[0; 32]; 8];
                    for a in &mut v {
                        *a = scan.node()?;
                    }
                    octary(&v)?
                };
                next.write_all(&p)?;
            }
            files.push(finish(next)?);
            n /= arity;
        }
        files.last().unwrap().sync_all()?;
        let r = read(files.last().unwrap(), 0)?;
        Ok((Self(files), r))
    }
    fn path(&self, mut i: usize) -> Result<Vec<[Node; 7]>> {
        let mut path = vec![];
        for f in &self.0[..self.0.len() - 1] {
            let mut s = [[0; 32]; 7];
            for (slot, pos) in (0..8).filter(|&j| j != i % 8).enumerate() {
                s[slot] = read(f, (i / 8) * 8 + pos)?;
            }
            path.push(s);
            i /= 8;
        }
        Ok(path)
    }
}

pub struct Replica {
    depth: usize,
    labels: Vec<File>,
    sources: Tree,
    columns: Tree,
    replicas: Tree,
    statement: Statement,
}
impl Replica {
    /// Requires about 489 GiB of scratch space plus the already packed input.
    /// Caller authenticates the context and authorized comm_d before entry.
    pub fn seal(root: &Path, context: [u8; 281], source: impl Read) -> Result<Self> {
        Self::create(root, context, source, DEPTH)
    }
    fn create(
        root: &Path,
        context: [u8; 281],
        mut source: impl Read,
        depth: usize,
    ) -> Result<Self> {
        let mut statement = Statement {
            context,
            comm_c: [0; 32],
            comm_r: [0; 32],
            stage: Stage::Screen,
        };
        statement.draw(depth)?;
        let n = 1usize << depth;
        let mut data = BufWriter::with_capacity(1 << 20, file(root, "data")?);
        for _ in 0..n {
            let mut node = [0; 32];
            source.read_exact(&mut node)?;
            ensure!(
                node[31] < 64 && (context[184] != 0 || node == [0; 32]),
                "invalid packed data"
            );
            data.write_all(&node)?;
        }
        ensure!(source.read(&mut [0])? == 0, "extra source bytes");
        let (sources, d) = Tree::build(root, "source", finish(data)?, n, 2)?;
        ensure!(context[217..249] == d, "assignment data mismatch");
        if depth == DEPTH {
            eprintln!("source tree verified");
        }
        let g = graph(depth)?;
        let id = statement.replica();
        let mut labels: Vec<File> = vec![];
        for layer in 1..=LAYERS {
            let mut current = LabelWriter::new(file(root, &format!("layer-{layer}"))?);
            for i in 0..n {
                if depth == DEPTH && i % (1 << 24) == 0 {
                    eprintln!("layer={layer} nodes={i}");
                }
                let mut header = [0; 64];
                header[..32].copy_from_slice(&id);
                header[32..36].copy_from_slice(&(layer as u32).to_be_bytes());
                header[36..44].copy_from_slice(&(i as u64).to_be_bytes());
                let mut sha = Sha256::new().chain_update(header);
                if i != 0 {
                    let mut indices = [0; 14];
                    g.parents(i, &mut indices)?;
                    let mut row = [[0; 32]; 14];
                    let k = if layer == 1 { 6 } else { 14 };
                    for j in 0..k {
                        let index = indices[j] as usize;
                        row[j] = if j < 6 {
                            current.parent(index)?
                        } else {
                            read(&labels[layer - 2], index)?
                        };
                    }
                    for j in 0..TOTAL_PARENTS {
                        Digest::update(&mut sha, row[j % k]);
                    }
                }
                let mut node: Node = sha.finalize().into();
                node[31] &= 63;
                current.push(node)?;
            }
            labels.push(current.finish()?)
        }
        let mut c = BufWriter::with_capacity(1 << 20, file(root, "columns")?);
        let mut streams: Vec<_> = labels.iter().map(|f| Scan::new(f, n)).collect();
        let mut packed = Scan::new(&sources.0[0], n);
        let mut r = BufWriter::with_capacity(1 << 20, file(root, "replica")?);
        for i in 0..n {
            if depth == DEPTH && i % (1 << 24) == 0 {
                eprintln!("columns nodes={i}");
            }
            let mut l = [[0; 32]; LAYERS];
            for (label, f) in l.iter_mut().zip(&mut streams) {
                *label = f.node()?
            }
            c.write_all(&column_hash(i as u32, &l)?)?;
            r.write_all(&(scalar(&packed.node()?)? + scalar(&l[LAYERS - 1])?).to_bytes_le())?;
        }
        let (columns, comm_c) = Tree::build(root, "column", finish(c)?, n, 8)?;
        let (replicas, comm_r) = Tree::build(root, "encoded", finish(r)?, n, 8)?;
        statement.comm_c = comm_c;
        statement.comm_r = comm_r;
        Ok(Self {
            depth,
            labels,
            sources,
            columns,
            replicas,
            statement,
        })
    }
    pub fn statement(&self, stage: Stage) -> Statement {
        Statement {
            stage,
            ..self.statement.clone()
        }
    }
    fn column(&self, i: u32) -> Result<ColumnOpening> {
        let mut labels = [[0; 32]; LAYERS];
        for (j, f) in self.labels.iter().enumerate() {
            labels[j] = read(f, i as usize)?;
        }
        Ok(ColumnOpening {
            index: i,
            labels,
            path: self.columns.path(i as usize)?,
        })
    }
    pub fn open(&self, stage: Stage) -> Result<Vec<Opening>> {
        let g = graph(self.depth)?;
        self.statement(stage)
            .draw(self.depth)?
            .0
            .into_iter()
            .map(|idx| {
                let index = idx as usize;
                let mut positions = [0; 14];
                g.parents(index, &mut positions)?;
                let parents = positions
                    .iter()
                    .map(|&p| self.column(p))
                    .collect::<Result<Vec<_>>>()?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("parent count"))?;
                let mut path = vec![];
                for level in 0..self.depth {
                    path.push(read(&self.sources.0[level], (index >> level) ^ 1)?);
                }
                Ok(Opening {
                    column: self.column(idx)?,
                    parents,
                    data: read(&self.sources.0[0], index)?,
                    source_path: path,
                    encoded: read(&self.replicas.0[0], index)?,
                    replica_path: self.replicas.path(index)?,
                })
            })
            .collect()
    }
    /// Re-read and decode. Write only to a new quarantine file. The caller must
    /// discard a partial stream on any error and authenticate the archive manifest.
    #[allow(deprecated)]
    pub fn recover(&self, mut sink: impl Write) -> Result<()> {
        let mut frontier = vec![None; self.depth + 1];
        // Recompute the replica root from the very bytes being decoded. Keep
        // one partial octary group per level, independent of stored path files.
        let height = self.depth / 3;
        let mut groups = vec![[[0u8; 32]; 8]; height + 1];
        let n = 1usize << self.depth;
        let mut encoded = Scan::new(&self.replicas.0[0], n);
        let mut last = Scan::new(&self.labels[LAYERS - 1], n);
        for i in 0..n {
            let mut node = encoded.node()?;
            let enc = scalar(&node)?;
            let mut pos = i;
            for group in &mut groups {
                group[pos % 8] = node;
                if pos % 8 != 7 {
                    break;
                }
                node = octary(group)?;
                pos /= 8;
            }
            let key = scalar(&last.node()?)?;
            let mut data = (enc - key).to_bytes_le();
            ensure!(
                data[31] < 64 && (self.statement.context[184] != 0 || data == [0; 32]),
                "invalid decoded data"
            );
            sink.write_all(&data)?;
            for entry in &mut frontier {
                if let Some(left) = entry.take() {
                    data = parent_d(left, data)
                } else {
                    *entry = Some(data);
                    break;
                }
            }
        }
        ensure!(
            groups[height][0] == self.statement.comm_r,
            "failed recovered comm_r"
        );
        ensure!(
            frontier[self.depth].unwrap() == self.statement.context[217..249],
            "failed recovered comm_d"
        );
        Ok(())
    }
}

fn sized(root: &Path, name: &str, n: usize) -> Result<File> {
    let path = root.join(name);
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular file"
    );
    let f = File::open(path)?;
    ensure!(f.metadata()?.len() == 32 * n as u64, "wrong store length");
    Ok(f)
}
impl Tree {
    fn reopen(
        root: &Path,
        first: &str,
        prefix: &str,
        mut n: usize,
        arity: usize,
        expected: Node,
    ) -> Result<Self> {
        let mut levels = vec![sized(root, first, n)?];
        while n > 1 {
            n /= arity;
            levels.push(sized(root, &format!("{prefix}-{}", levels.len()), n)?);
        }
        ensure!(
            read(levels.last().unwrap(), 0)? == expected,
            "store root mismatch"
        );
        Ok(Self(levels))
    }
}

/// Derived independently from the authenticated recovery plan and finalised
/// registry. Heights here are block heights, not local seconds or epochs.
pub struct Assignment {
    pub context: [u8; 281],
    pub lost_provider: Node,
    pub detected_height: u64,
    pub deadline_height: u64,
}
impl Replica {
    /// Open in a private directory controlled by the verifier. Recheck both
    /// proof stages against the same registration, then decode and authenticate
    /// all bytes. The caller must validate the actual plan, authority, chain,
    /// and receipt finality. This returns no permission to delete files.
    pub fn audit_replacement(
        root: &Path,
        assignment: &Assignment,
        committed: Statement,
        screen: &[u8],
        commit: &[u8],
    ) -> Result<()> {
        Self::check_replacement(root, assignment, committed, screen, commit, DEPTH)
    }
    fn check_replacement(
        root: &Path,
        assignment: &Assignment,
        committed: Statement,
        screen: &[u8],
        commit: &[u8],
        depth: usize,
    ) -> Result<()> {
        let ctx = committed.context;
        ensure!(
            ctx == assignment.context
                && ctx[184] == 1
                && ctx[72..104] != assignment.lost_provider
                && ctx[249..] != [0; 32],
            "invalid replacement assignment"
        );
        let Stage::Commit {
            height, inclusion, ..
        } = committed.stage
        else {
            anyhow::bail!("missing commit round")
        };
        ensure!(
            height >= assignment.detected_height && inclusion <= assignment.deadline_height,
            "repair outside deadline"
        );
        committed.draw(depth)?;
        let store = Self::reopen_at(root, committed, depth)?;
        for (stage, proof) in [
            (Stage::Screen, screen),
            (store.statement.stage.clone(), commit),
        ] {
            ensure!(!proof.is_empty() && proof.len() <= 256 * 1024, "proof size");
            let opened = store.open(stage.clone())?;
            encoding::verify(proof, store.statement(stage).authenticate(depth, &opened)?)?;
        }
        store.recover(std::io::sink())
    }
    /// The caller supplies an authenticated registration from outside the store.
    /// Opening validates lengths and roots. Use recover to check every replica byte.
    pub fn reopen(root: &Path, committed: Statement) -> Result<Self> {
        Self::reopen_at(root, committed, DEPTH)
    }
    fn reopen_at(root: &Path, committed: Statement, depth: usize) -> Result<Self> {
        committed.draw(depth)?;
        let ctx = committed.context;
        let n = 1usize << depth;
        let labels = (1..=LAYERS)
            .map(|i| sized(root, &format!("layer-{i}"), n))
            .collect::<Result<Vec<_>>>()?;
        let store = Self {
            depth,
            labels,
            sources: Tree::reopen(root, "data", "source", n, 2, ctx[217..249].try_into()?)?,
            columns: Tree::reopen(root, "columns", "column", n, 8, committed.comm_c)?,
            replicas: Tree::reopen(root, "replica", "encoded", n, 8, committed.comm_r)?,
            statement: committed,
        };
        Ok(store)
    }

    /// The window height is the authenticated draw height, never the epoch number.
    /// Caller validates the finalized chain, schedule, and plan independently.
    pub fn audit_retention(
        root: &Path,
        assignment: &Assignment,
        committed: Statement,
        screen: &[u8],
        commit: &[u8],
        read: &Retention<'_>,
    ) -> Result<()> {
        Self::retained_at(root, assignment, committed, screen, commit, read, DEPTH)
    }
    fn retained_at(
        root: &Path,
        assignment: &Assignment,
        committed: Statement,
        screen: &[u8],
        commit: &[u8],
        read: &Retention<'_>,
        depth: usize,
    ) -> Result<()> {
        let Stage::Commit { inclusion, .. } = committed.stage else {
            anyhow::bail!("commit required")
        };
        ensure!(
            inclusion <= read.accepted_height
                && read.accepted_height <= assignment.deadline_height
                && read.draw_height > read.accepted_height,
            "missing timely acceptance or later retrieval"
        );
        ensure!(
            read.expected_predecessor != [0; 32]
                && committed.context[249..] == read.expected_predecessor,
            "different predecessor"
        );
        read.window
            .verify_at(&committed, read.provider, read.response, depth)?;
        Self::check_replacement(root, assignment, committed, screen, commit, depth)
    }
}
pub struct Retention<'a> {
    pub expected_predecessor: Node,
    pub accepted_height: u64,
    pub draw_height: u64,
    pub window: &'a Window,
    pub provider: &'a [u8],
    pub response: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    pub(super) fn input(depth: usize) -> ([u8; 281], Vec<u8>) {
        let mut ctx = [1; 281];
        ctx[40..72].copy_from_slice(&profile());
        ctx[112..120].copy_from_slice(&1u64.to_le_bytes());
        let mut leaves = vec![];
        for i in 0..1u32 << depth {
            let mut v: Node = Sha256::digest(i.to_le_bytes()).into();
            v[31] &= 63;
            leaves.push(v);
        }
        let raw = leaves.concat();
        while leaves.len() > 1 {
            leaves = leaves
                .chunks_exact(2)
                .map(|x| parent_d(x[0], x[1]))
                .collect();
        }
        ctx[217..249].copy_from_slice(&leaves[0]);
        (ctx, raw)
    }
    pub(super) struct Scratch(pub(super) std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn two_stages_and_recovery() -> Result<()> {
        const SMALL: usize = 9;
        let (ctx, raw) = input(SMALL);
        let dir = std::env::temp_dir().join(format!("fort-sdr-{}-test", std::process::id()));
        std::fs::create_dir(&dir)?;
        let _guard = Scratch(dir.clone());
        let start = Instant::now();
        let store = Replica::create(&dir, ctx, raw.as_slice(), SMALL)?;
        let screen = store.statement(Stage::Screen);
        let a = store.open(Stage::Screen)?;
        let ia = screen.authenticate(SMALL, &a)?;
        let proof = encoding::prove(ia.clone())?;
        encoding::verify(&proof, ia.clone())?;
        assert!(screen.verify(&a, &proof).is_err());
        let mut extra = proof.clone();
        extra.push(0);
        assert!(encoding::verify(&extra, ia.clone()).is_err());
        let mut wrong = ia.clone();
        wrong.transcript[0] ^= 1;
        assert!(encoding::verify(&proof, wrong).is_err());
        let commit = Stage::Commit {
            height: 7,
            delay: 4,
            window: 5,
            inclusion: 16,
            beacon: [3; 32],
        };
        let stmt = store.statement(commit.clone());
        let b = store.open(commit)?;
        let ib = stmt.authenticate(SMALL, &b)?;
        assert!(encoding::verify(&proof, ib.clone()).is_err());
        let proof2 = encoding::prove(ib.clone())?;
        encoding::verify(&proof2, ib)?;
        for t in 0..9 {
            let mut bad = b.clone();
            match t {
                0 => bad.swap(0, 1),
                1 => bad[0].parents[1].index ^= 1,
                2 => bad[0].parents[1].labels[1][1] ^= 1,
                3 => bad[0].data[0] ^= 1,
                4 => bad[0].column.labels[8][0] ^= 1,
                5 => bad[0].encoded[0] ^= 1,
                6 => bad[0].replica_path[0][0] = [255; 32],
                7 => bad[0].source_path.truncate(1),
                _ => bad.truncate(3),
            }
            assert!(stmt.authenticate(SMALL, &bad).is_err(), "mutation {t}");
        }
        // STORAGE-007: RC sector (kind=0) with non-reserved comm_d MUST fail in draw() before openings.
        let mut rc = screen.clone();
        rc.context[184..217].fill(0);
        assert!(
            rc.authenticate(SMALL, &a)
                .err()
                .unwrap()
                .to_string()
                .contains("RC sector (kind=0) comm_d must equal reserved_comm_d")
        );
        // Even if RC sets comm_d to reserved_comm_d(SMALL), non-zero data leaf MUST still be rejected.
        rc.context[217..249].copy_from_slice(&reserved_comm_d(SMALL));
        assert_eq!(
            rc.authenticate(SMALL, &a).err().unwrap().to_string(),
            "wrong path depth or data node"
        );
        // AC sector (kind=1) with reserved_comm_d(SMALL) MUST be rejected.
        let mut ac_zero = screen.clone();
        ac_zero.context[217..249].copy_from_slice(&reserved_comm_d(SMALL));
        assert!(
            ac_zero
                .authenticate(SMALL, &a)
                .err()
                .unwrap()
                .to_string()
                .contains("AC sector (kind=1) comm_d must not equal reserved_comm_d")
        );
        assert_eq!(reserved_comm_d(DEPTH), fort_crypto::fip106_reserved_comm_d());
        let mut recovered = vec![];
        store.recover(&mut recovered)?;
        assert_eq!(raw, recovered);
        eprintln!("isolated graph nodes=512 layers=11 bytes={} comm_d={} comm_c={} comm_r_last={} screen={} commit={} recovered={} elapsed_ms={}",raw.len(),hex::encode(&ctx[217..249]),hex::encode(stmt.comm_c),hex::encode(stmt.comm_r),proof.len(),proof2.len(),recovered.len(),start.elapsed().as_millis());
        let mut mismatched = store;
        mismatched.statement.comm_r[0] ^= 1;
        assert_eq!(
            mismatched.recover(std::io::sink()).unwrap_err().to_string(),
            "failed recovered comm_r"
        );
        drop(mismatched);
        let mut plan = Assignment {
            context: ctx,
            lost_provider: [9; 32],
            detected_height: 6,
            deadline_height: 16,
        };
        let check = |p: &Assignment| {
            Replica::check_replacement(&dir, p, stmt.clone(), &proof, &proof2, SMALL)
        };
        check(&plan)?;
        eprintln!(
            "replacement reopened and verified through both stages, elapsed_ms={} prune=false",
            start.elapsed().as_millis()
        );
        plan.deadline_height = 15;
        assert!(check(&plan).is_err());
        plan.deadline_height = 16;
        plan.lost_provider = [1; 32];
        assert!(check(&plan).is_err());
        plan.lost_provider = [9; 32];
        plan.context[185] ^= 1;
        assert!(check(&plan).is_err());
        plan.context[185] ^= 1;
        let replica = OpenOptions::new().write(true).open(dir.join("replica"))?;
        // Index zero is never an admission draw. The full readback must still notice.
        replica.write_all_at(&[255; 32], 0)?;
        assert!(check(&plan).is_err());
        replica.set_len(raw.len() as u64 - 1)?;
        assert!(check(&plan).is_err());
        Ok(())
    }
    #[test]
    fn reserved_capacity_zero_data() -> Result<()> {
        const SMALL: usize = 9;
        let (mut ctx, mut raw) = input(SMALL);
        ctx[184..217].fill(0);
        raw.fill(0);
        let mut root = [0; 32];
        for _ in 0..SMALL {
            root = parent_d(root, root);
        }
        ctx[217..249].copy_from_slice(&root);
        let dir = std::env::temp_dir().join(format!("fort-sdr-{}-rc", std::process::id()));
        std::fs::create_dir(&dir)?;
        let _guard = Scratch(dir.clone());
        let store = Replica::create(&dir, ctx, raw.as_slice(), SMALL)?;
        let openings = store.open(Stage::Screen)?;
        store
            .statement(Stage::Screen)
            .authenticate(SMALL, &openings)?;
        let mut out = vec![];
        store.recover(&mut out)?;
        assert_eq!(out, raw);
        Ok(())
    }
    #[test]
    fn full_geometry_and_round_limits() -> Result<()> {
        let g = graph(DEPTH)?;
        let mut parents = [0; 14];
        for i in [1, 2, 7340032, (1 << 30) - 1] {
            g.parents(i, &mut parents)?;
            assert!(parents[..6].iter().all(|&p| (p as usize) < i));
            assert!(parents[6..].iter().all(|&p| p < 1 << 30));
            eprintln!("graph depth=30 node={i} parents={parents:?}");
        }
        let (ctx, _) = input(9);
        let mut st = Statement {
            context: ctx,
            comm_c: [1; 32],
            comm_r: [2; 32],
            stage: Stage::Screen,
        };
        assert_eq!(st.indices()?.len(), COUNT);
        for (height, delay, window, inclusion) in [
            (0, 0, 1, 1),
            (0, 1, 0, 2),
            (7, 4, 5, 11),
            (7, 4, 5, 17),
            (u64::MAX, 1, 2, 3),
            (u64::MAX - 2, 1, 2, u64::MAX),
        ] {
            st.stage = Stage::Commit {
                height,
                delay,
                window,
                inclusion,
                beacon: [1; 32],
            };
            assert!(st.indices().is_err());
        }
        Ok(())
    }
}
