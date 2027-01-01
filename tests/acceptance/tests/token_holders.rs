//! A large existing balance map must not stop the next recipient from receiving tokens.
use fort_crypto::{fip4_selector, random_bytes, Address};
use fort_state::{
    AccessScope, Account, SqliteStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

fn word(val: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&val.to_le_bytes());
    bytes
}

fn balance_key(holder: u64) -> Vec<u8> {
    [b"b:".as_slice(), &word(holder)].concat()
}

#[tokio::test]
async fn frc20_adds_a_holder_beyond_the_code_and_value_size_limits() {
    let n = if std::env::var_os("FORT_LARGE_TOKEN_MAP").is_some() {
        100_000
    } else {
        4096
    };
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm"
    ))
    .unwrap();
    fort_vm::check_deploy_code_size(&wasm).unwrap();
    let vm = FortVm::with_v17_defaults().unwrap();
    let prepared = vm.prepare_contract_onchain(&wasm).unwrap();
    let path = std::env::temp_dir().join(format!(
        "fort-balances-{}.sqlite",
        hex::encode(random_bytes::<12>().unwrap())
    ));
    let db = Arc::new(SqliteStateProvider::open(&path).unwrap());
    let contract = Address([99; 32]);
    let mut batch = StateWriteBatch::default();
    batch
        .code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    batch.accounts.insert(
        contract,
        Account {
            code_hash: Some(prepared.code_hash),
            ..Default::default()
        },
    );
    // Seed independent balances in the reference contract's actual SQLite layout.
    for holder in 1..=n {
        batch
            .storage
            .insert((contract, balance_key(holder)), Some(word(2).to_vec()));
    }
    batch
        .storage
        .insert((contract, b"m:init".to_vec()), Some(vec![1]));
    batch
        .storage
        .insert((contract, b"m:supply".to_vec()), Some(word(2 * n).to_vec()));
    db.commit_batch(batch).unwrap();
    let event_key = |idx: u64| [b"e:".as_slice(), &idx.to_le_bytes()].concat();
    let transfer = |step: u64, from: u64, to: u64, db: Arc<SqliteStateProvider>| {
        let ctx = ChainCallContext {
            block_height: 1,
            block_timestamp: 1,
            tx_hash: word(to),
            caller_tag: word(from),
            contract_address: contract,
            attached_value_commitment: [0; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
        };
        let mut data = fip4_selector("transfer(tag40,uint256)").to_vec();
        data.extend_from_slice(&fort_crypto::derive_tag40(word(to), 4314, contract));
        data.extend_from_slice(&word(1));
        vm.execute_contract(
            prepared.code_hash,
            &prepared.component_bytes,
            ctx,
            data,
            100_000,
            StateSnapshot::from_provider(db),
            AccessScope::Restricted {
                reads: [b"m:init".to_vec()].into_iter().collect(),
                writes: [
                    balance_key(from),
                    balance_key(to),
                    b"e:len".to_vec(),
                    event_key(step),
                ]
                .into_iter()
                .collect(),
                delegate_targets: Default::default(),
            },
            0,
        )
    };
    for (step, (from, to)) in [(n, n + 1), (1, n + 1), (n + 1, n)].into_iter().enumerate() {
        let result = transfer(step as u64, from, to, db.clone()).await.unwrap();
        assert_eq!(result.status, VmStatus::Success(vec![1]));
        let updates = result.write_batch.unwrap();
        assert_eq!(updates.storage.len(), 4);
        let now = std::time::Instant::now();
        db.commit_batch(updates).unwrap();
        println!(
            "holders {n} + 1, transfer {from} -> {to}, VM fuel {}, two writes, SQLite commit {:?}",
            result.fuel_consumed,
            now.elapsed()
        );
    }
    let roots = db.state_roots().unwrap();
    drop(db);
    let db = SqliteStateProvider::open(&path).unwrap();
    assert_eq!(roots, db.state_roots().unwrap());
    for holder in 1..=n + 1 {
        let value = if holder == 1 || holder == n + 1 { 1 } else { 2 };
        assert_eq!(
            db.get_storage(&contract, &balance_key(holder))
                .unwrap()
                .unwrap(),
            word(value)
        );
    }
    assert_eq!(
        db.get_storage(&contract, b"m:supply").unwrap().unwrap(),
        word(2 * n)
    );
    drop(db);
    std::fs::remove_file(path).unwrap();
}
