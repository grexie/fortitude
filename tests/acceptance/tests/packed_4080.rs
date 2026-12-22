//! Offline test with a read-only export of the 38 pinned Chain 4080 blocks.
use fort_node::{history::InlineHistory, Block, FinalityCertificate};
use fort_state::{SqliteStateProvider, StateProvider};
use std::{fs, path::PathBuf, sync::Arc};

#[test]
fn packed_chain_4080() {
    let Some(export) = std::env::var_os("FORT_4080_EXPORT") else {
        return;
    };
    let source = PathBuf::from(export);
    let dir = std::env::temp_dir().join(hex::encode(fort_crypto::random_bytes::<16>().unwrap()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("history.sqlite");
    let open = || {
        SqliteStateProvider::open_with_history(&path, Some(Arc::new(InlineHistory(4080)))).unwrap()
    };
    let db = open();
    let mut chain = Vec::new();
    let mut last = None;
    for h in 1..=38 {
        let b: Block =
            serde_json::from_slice(&fs::read(source.join(format!("block-{h}.json"))).unwrap())
                .unwrap();
        assert_eq!((b.header.chain_id, b.header.height), (4080, h));
        assert!(b.header.verify_proposer_sig());
        if let Some(parent) = last {
            assert_eq!(b.header.parent_hash, parent);
        }
        last = Some(b.header.block_hash());
        if h == 20 || h == 38 {
            let pin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../../deploy/historical-certs/chain-4080/height-{h}.json"
            ));
            let cert: FinalityCertificate =
                serde_json::from_slice(&fs::read(pin).unwrap()).unwrap();
            assert_eq!(Some(cert.block_hash), last);
        }
        let raw = serde_json::to_string(&b).unwrap();
        db.persist_block_and_receipts(h, &raw, &[]).unwrap();
        chain.push(raw);
    }
    let mut meta = db.get_chain_meta().unwrap();
    meta.height = 38;
    meta.finalized_height = 38;
    meta.last_block_hash = last.unwrap();
    meta.finalized_block_hash = last.unwrap();
    db.commit_chain_meta(meta).unwrap();
    let used = || {
        let bytes = fs::read(&path).unwrap();
        let free = u32::from_be_bytes(bytes[36..40].try_into().unwrap()) as usize;
        let page = u16::from_be_bytes(bytes[16..18].try_into().unwrap()) as usize;
        bytes.len() - free * (if page == 1 { 65536 } else { page })
    };
    let before = used();
    for h in 1..=22 {
        assert_eq!(db.cool_history(16).unwrap(), Some(h));
    }
    assert_eq!(db.cool_history(16).unwrap(), None);
    let after = used();
    assert!(after < before);
    drop(db);
    let check = |db: &SqliteStateProvider| {
        for (i, raw) in chain.iter().enumerate() {
            assert_eq!(
                db.load_persisted_block_json(i as u64 + 1).unwrap().as_ref(),
                Some(raw)
            );
        }
    };
    let db = open();
    check(&db);
    assert_eq!(db.rehydrate_history().unwrap(), 22);
    drop(db);
    check(&SqliteStateProvider::open(&path).unwrap());
    println!("4080: 22 packed + 16 hot. SQLite used {before} -> {after}. All 38 verified after restart and rollback.");
    fs::remove_dir_all(dir).unwrap();
}
