//! Opt-in, disposable synthetic archive. No live chain, credentials or policy.
use super::*;
use fort_crypto::{PqKeypair, SigAlg};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    time::Instant,
};

/// Use a new private directory on a dedicated volume. The operator owns
/// retention of the resulting evidence. Refuse to reuse a previous run.
pub fn full_trial(root: &Path) -> Result<()> {
    let key = PqKeypair::generate(SigAlg::MlDsa65)?;
    let mut data_root = [1u8; 32];
    for _ in 0..DEPTH {
        data_root = parent_d(data_root, data_root);
    }
    trial(
        root,
        DEPTH,
        key,
        io::repeat(1).take(32u64 << DEPTH),
        data_root,
        false,
    )
}

fn save(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut f = file(root, name)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Rehearse a recovered shard from the acceptance suite with a real
/// eleven-layer reduced seal. Authenticate the packed prefix against the
/// independently computed full-sector root, including all zero padding.
pub fn repair_fixture(root: &Path, prefix: &Path, expected: Node) -> Result<()> {
    repair_at(root, prefix, expected, 15)
}

/// Offline replacement only. Production width is 32 GiB, the 8 MiB run
/// tests streaming padding and batch boundaries without claiming qualification.
pub fn repair_padded(root: &Path, prefix: &Path, expected: Node, full: bool) -> Result<()> {
    repair_at(root, prefix, expected, if full { DEPTH } else { 18 })
}

fn repair_at(root: &Path, prefix: &Path, expected: Node, depth: usize) -> Result<()> {
    const D: usize = 15;
    let mut source = Vec::with_capacity(1 << 20);
    File::open(prefix)?
        .take((1 << 20) + 1)
        .read_to_end(&mut source)?;
    ensure!(source.len() == 1 << 20, "expected 1 MiB packed prefix");
    let mut leaves: Vec<Node> = source
        .chunks_exact(32)
        .map(|v| v.try_into().unwrap())
        .collect();
    let mut zero = [0; 32];
    for _ in 0..D {
        leaves = leaves
            .chunks_exact(2)
            .map(|x| parent_d(x[0], x[1]))
            .collect();
        zero = parent_d(zero, zero);
    }
    let mut full = leaves[0];
    let mut target = full;
    for d in D..DEPTH {
        full = parent_d(full, zero);
        if d + 1 == depth {
            target = full;
        }
        zero = parent_d(zero, zero);
    }
    ensure!(expected == full, "wrong recovered archive data root");
    let key = PqKeypair::generate(SigAlg::MlDsa65)?;
    let padding = (32u64 << depth) - source.len() as u64;
    let data = source.as_slice().chain(io::repeat(0).take(padding));
    trial(root, depth, key, data, target, true)?;
    let decoded = fs::read(root.join("recovered.fr32"))?;
    ensure!(decoded == source, "recovered prefix differs");
    eprintln!(
        "checked padded assignment {} reduced_fixture={}",
        hex::encode(full),
        depth != DEPTH
    );
    Ok(())
}

struct PackedPrefix(Vec<u8>);
impl Write for PackedPrefix {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min((1 << 20) - self.0.len());
        if buf[n..].iter().any(|&b| b != 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nonzero packed padding",
            ));
        }
        self.0.extend_from_slice(&buf[..n]);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn prefix_rejects_nonzero_padding() {
    let mut w = PackedPrefix(vec![1; (1 << 20) - 1]);
    w.write_all(&[1, 0, 0]).unwrap();
    assert_eq!(w.0.len(), 1 << 20);
    assert!(w.write_all(&[1]).is_err());
}

fn trial(
    root: &Path,
    depth: usize,
    key: PqKeypair,
    source: impl Read,
    data_root: Node,
    return_prefix: bool,
) -> Result<()> {
    let start = Instant::now();

    let mut context = [1u8; 281];
    context[..8].copy_from_slice(&4099u64.to_le_bytes());
    context[40..72].copy_from_slice(&profile());
    context[72..104].copy_from_slice(&hash(b"provider", &[&key.pubkey]));
    context[112..120].copy_from_slice(&1u64.to_le_bytes());
    context[217..249].copy_from_slice(&data_root);
    let bytes = 32u64 << depth;
    fs::DirBuilder::new().mode(0o700).create(root)?;
    save(root, "context", &context)?;
    save(root, "public", &key.pubkey)?;
    eprintln!("synthetic chain=4099 bytes={bytes} layers=11 depth={depth} activation=false pruning=false independent_hours=0");
    let plan = Assignment {
        context,
        lost_provider: [9; 32],
        detected_height: 2,
        deadline_height: 9,
    };
    let replica = Replica::create(root, context, source, depth)?;
    let meta = fs::metadata(root.join("replica"))?;
    ensure!(
        meta.len() == bytes && meta.blocks() * 512 >= bytes,
        "sparse or incomplete replica"
    );
    let prove = |s: &Replica, stage: Stage| -> Result<Vec<u8>> {
        let inputs = s
            .statement(stage.clone())
            .authenticate(depth, &s.open(stage)?)?;
        let proof = encoding::prove(inputs.clone())?;
        encoding::verify(&proof, inputs)?;
        Ok(proof)
    };
    let screen = prove(&replica, Stage::Screen)?;
    let pre = replica.statement(Stage::Screen);
    save(root, "commitments", &[pre.comm_c, pre.comm_r].concat())?;
    save(root, "screen.proof", &screen)?;
    eprintln!(
        "screen verified comm_d={} comm_c={} comm_r={} elapsed_s={}",
        hex::encode(data_root),
        hex::encode(pre.comm_c),
        hex::encode(pre.comm_r),
        start.elapsed().as_secs()
    );
    drop(replica);
    let stage = Stage::Commit {
        height: 3,
        delay: 2,
        window: 2,
        inclusion: 7,
        beacon: [4; 32],
    };
    let st = Statement {
        stage: stage.clone(),
        ..pre
    };
    let reopened = Replica::reopen_at(root, st.clone(), depth)?;
    let commit = prove(&reopened, stage)?;
    save(root, "commit.proof", &commit)?;
    drop(reopened);
    eprintln!("commit verified elapsed_s={}", start.elapsed().as_secs());
    let window = Window {
        epoch: 8,
        cohort: 13,
        anchor: [3; 32],
        beacon: [5; 32],
    };
    let restarted = Replica::reopen_at(root, st.clone(), depth)?;
    let response = restarted.respond(&window, &key)?;
    save(root, "window.response", &response)?;
    drop(restarted);
    let read = Retention {
        expected_predecessor: [1; 32],
        accepted_height: 8,
        draw_height: 10,
        window: &window,
        provider: &key.pubkey,
        response: &response,
    };
    // Run from the original in-memory assignment and commitments, not a
    // provider-selected statement from disk.
    let verify = || Replica::retained_at(root, &plan, st.clone(), &screen, &commit, &read, depth);
    verify()?;
    eprintln!("reopened verified signed_regions=32 bytes_recovered={bytes} elapsed_s={} pruning=false independent_hours=0",start.elapsed().as_secs());
    if return_prefix {
        let store = Replica::reopen_at(root, st.clone(), depth)?;
        let mut decoded = PackedPrefix(Vec::with_capacity(1 << 20));
        store.recover(&mut decoded)?;
        ensure!(decoded.0.len() == 1 << 20, "short packed prefix");
        save(root, "recovered.fr32", &decoded.0)?;
    }
    #[cfg(test)]
    {
        // Find a byte outside both admission draws and all 32 signed reads.
        // Damage only the disposable reduced test fixture.
        let (_, scheduled) = window.schedule(&st, &key.pubkey, depth)?;
        let screen_draw = st.clone();
        let screen_draw = Statement {
            stage: Stage::Screen,
            ..screen_draw
        }
        .draw(depth)?
        .0;
        let commit_draw = st.draw(depth)?.0;
        let off = (0..1usize << (depth - 7))
            .find(|i| {
                !scheduled.contains(i)
                    && !screen_draw
                        .iter()
                        .chain(commit_draw.iter())
                        .any(|n| (*n as usize) / 128 == *i)
            })
            .unwrap()
            * 4096;
        let f = OpenOptions::new().write(true).open(root.join("replica"))?;
        f.write_all_at(&[255; 32], off as u64)?;
        window.verify_at(&st, &key.pubkey, &response, depth)?;
        ensure!(verify().is_err(), "full readback missed corruption");
        eprintln!("rejected changed region outside signed draw");
    }
    Ok(())
}

#[test]
fn isolated_recovery_followed_by_signed_retrieval() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("fort-trial-{}", std::process::id()));
    ensure!(!dir.exists(), "fixture exists");
    let _guard = super::tests::Scratch(dir.clone());
    // Reproducible public test vector with varied packed limbs. A repeated
    // low-byte input can produce a constant carry column in debug builds.
    // No provider key from this fixture is used outside the disposable test.
    let (ctx, raw) = super::tests::input(15);
    let key = PqKeypair::from_seed(SigAlg::MlDsa65, &[37; 32])?;
    trial(
        &dir,
        15,
        key,
        raw.as_slice(),
        ctx[217..249].try_into()?,
        true,
    )
}

#[test]
fn reject_unrelated_repair_before_creating_store() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("fort-prefix-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let _guard = super::tests::Scratch(dir.clone());
    let prefix = dir.join("packed");
    let target = dir.join("replacement");
    fs::write(&prefix, vec![0u8; 1 << 20])?;
    assert!(repair_fixture(&target, &prefix, [1; 32]).is_err());
    assert!(!target.exists());
    fs::write(&prefix, [0; 128])?;
    assert!(repair_fixture(&target, &prefix, [1; 32]).is_err());
    assert!(!target.exists());
    Ok(())
}
