use fort_node::archive_reader::{ArchiveHead, BoundedReader};
use fort_node::{packed, Block};
use sha3::{Digest, Sha3_256};
use std::{fs, path::PathBuf};
fn mount() -> PathBuf {
    let m = std::env::temp_dir().join(hex::encode(fort_crypto::random_bytes::<16>().unwrap()));
    fs::create_dir(&m).unwrap();
    m
}
#[test]
fn carry_restart_and_budget() {
    let dir = mount();
    let mut head = ArchiveHead::new(4099, [9; 32]);
    let mut stream = BoundedReader::new(head.clone(), dir.clone(), 2048).unwrap();
    let val = |h: u64| Sha3_256::digest(h.to_le_bytes()).repeat(if h % 19 == 0 { 70 } else { 2 });
    for h in 1..=257 {
        head.append_verified(&dir, h, &val(h)).unwrap();
        stream.advance(head.clone()).unwrap();
        assert_eq!(stream.get(h).unwrap(), val(h));
        assert_eq!(stream.get(1).unwrap(), val(1));
    }
    let encoded = head.encode();
    assert_eq!(encoded.len(), 2360);
    let root = head.digest();
    let trusted = ArchiveHead::open(4099, [9; 32], 257, root, &encoded).unwrap();
    assert!(ArchiveHead::open(4099, [9; 32], 256, root, &encoded).is_err());
    assert!(ArchiveHead::open(4099, [8; 32], 257, root, &encoded).is_err());
    assert!(ArchiveHead::open(4099, [9; 32], 257, [0; 32], &encoded).is_err());
    assert!(head.append_verified(&dir, 259, &[1]).is_err());
    assert!(head
        .append_verified(&dir.join("missing"), 258, &[1])
        .is_err());
    assert_eq!(head.digest(), root);
    let mut reader = BoundedReader::new(trusted, dir.clone(), 2048).unwrap();
    for h in (1..=257).rev() {
        assert_eq!(reader.get(h).unwrap(), val(h));
        assert!(reader.cached_bytes() <= 2048 && reader.cached_count() <= 16);
    }
    assert!(reader.get(0).is_err() && reader.get(258).is_err());
    let mut direct = BoundedReader::new(head, dir.clone(), 0).unwrap();
    assert_eq!(direct.get(257).unwrap(), val(257));
    assert_eq!(direct.cached_bytes(), 0);
    let leaf = fs::read_dir(&dir)
        .unwrap()
        .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
        .map(|p| p.unwrap().path())
        .find(|p| fs::read(p).unwrap() == val(257))
        .unwrap();
    fs::write(&leaf, val(252)).unwrap();
    assert!(direct.get(257).is_err());
    fs::remove_file(&leaf).unwrap();
    assert!(direct.get(257).is_err());
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn shared_export() {
    let Some(path) = std::env::var_os("FORT_4080_EXPORT") else {
        return;
    };
    let src = PathBuf::from(path);
    let dir = mount();
    let mut head = ArchiveHead::new(4080, fort_node::default_genesis_hash(4080));
    let original = |h: u64| {
        serde_json::from_slice::<Block>(&fs::read(src.join(format!("block-{h}.json"))).unwrap())
            .unwrap()
    };
    let mut parent = None;
    for h in 1..=38 {
        let b = original(h);
        assert_eq!((b.header.chain_id, b.header.height), (4080, h));
        assert!(b.header.verify_proposer_sig());
        if let Some(prev) = parent {
            assert_eq!(b.header.parent_hash, prev)
        }
        parent = Some(b.header.block_hash());
        let frame = packed::encode_archive(b.clone()).unwrap();
        assert_eq!(b, packed::decode_archive(&frame).unwrap());
        head.append_verified(&dir, h, &frame).unwrap();
    }
    let n = || {
        fs::read_dir(&dir)
            .unwrap()
            .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
            .map(|p| p.unwrap().metadata().unwrap().len())
            .sum::<u64>()
    };
    let size = n();
    let mut peak = 0;
    for _ in 0..3 {
        let mut r = BoundedReader::new(head.clone(), dir.clone(), 256 * 1024).unwrap();
        for step in 0..38 {
            let h = 1 + (step * 17) % 38;
            let cold = r.get(h).unwrap();
            assert_eq!(original(h), packed::decode_archive(&cold).unwrap());
            peak = peak.max(r.cached_bytes());
            assert!(r.cached_bytes() <= 256 * 1024);
        }
        assert_eq!(
            original(20),
            packed::decode_archive(&r.get(20).unwrap()).unwrap()
        );
    }
    assert_eq!(size, n());
    println!("shared test: 3 readers x 38 real blocks, one archive including index {size} bytes, peak retained payload per reader {peak}, cap 262144, frontier {}", head.encode().len());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reject_divergent_advance_without_losing_old_window() {
    let dir = mount();
    let mut base = ArchiveHead::new(4099, [5; 32]);
    for h in 1..=13 {
        base.append_verified(&dir, h, &h.to_le_bytes()).unwrap()
    }
    let mut reader = BoundedReader::new(base.clone(), dir.clone(), 128).unwrap();
    assert_eq!(reader.get(12).unwrap(), 12u64.to_le_bytes());
    for (alter, last) in [(1, 15), (8, 32), (10, 32), (13, 16)] {
        let mut other = ArchiveHead::new(4099, [5; 32]);
        for h in 1u64..=last {
            let val = if h == alter { 9000 } else { h };
            other.append_verified(&dir, h, &val.to_le_bytes()).unwrap()
        }
        assert!(reader.advance(other).is_err());
        assert_eq!(reader.cached_bytes(), 8);
        assert_eq!(reader.get(12).unwrap(), 12u64.to_le_bytes());
    }
    for h in 14..=65 {
        base.append_verified(&dir, h, &h.to_le_bytes()).unwrap()
    }
    reader.advance(base).unwrap();
    assert_eq!(reader.cached_count(), 0);
    assert_eq!(reader.get(13).unwrap(), 13u64.to_le_bytes());
    fs::remove_dir_all(dir).unwrap()
}
