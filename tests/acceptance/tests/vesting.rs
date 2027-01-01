use fort_crypto::{fip4_selector, sha3_256, INIT_SELECTOR};
use fort_state::{
    treasury::*, vesting::*, AccessScope, Account, SqliteStateProvider, StateProvider,
    StateSnapshot,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

#[tokio::test]
async fn five_immutable_fort_vesting_contracts() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/treasury-vesting/target/wasm32-wasip2/release/treasury_vesting.wasm"
    ))
    .expect("build examples/treasury-vesting per README");
    let dao_bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/FortitudeGrantsDAO.wasm"
    ))
    .expect("read contracts/FortitudeGrantsDAO.wasm");
    let vm = FortVm::with_defaults().unwrap().for_protocol(18);
    let prepared = vm.prepare_contract_onchain(&bytes).unwrap();
    let prep_dao = vm.prepare_contract_onchain(&dao_bytes).unwrap();
    let code = &prepared.component_bytes;
    let hash = prepared.code_hash;
    let start = 1_900_000_000_000;
    let grexie = MainnetTreasury::GrexieTreasury.recipient().unwrap();
    let dao_contract = dao_treasury_address_for_chain(4134);
    assert!(vesting_genesis_dao_v2(4080, start, code, hash, &grexie, dao_contract).is_err());
    assert!(vesting_genesis_dao_v2(4134, start, code, [0; 32], &grexie, dao_contract).is_err());
    let mut batch =
        vesting_genesis_dao_v2(4134, start, code, hash, &grexie, dao_contract).unwrap();
    assert_eq!(batch.accounts.len(), 8);
    assert_eq!(batch.custody_updates.len(), 3);
    assert_eq!(batch.new_notes.len(), 1);
    assert_eq!(
        batch.accounts.values().map(|a| a.balance).sum::<u128>(),
        TOTAL_GENESIS_VESTING_FORT - ROLE0_INITIAL_RELEASE_FORT
    );
    batch
        .code
        .insert(prep_dao.code_hash, prep_dao.component_bytes.clone());
    batch.accounts.insert(
        dao_contract,
        Account {
            balance: 0,
            code_hash: Some(prep_dao.code_hash),
            ..Default::default()
        },
    );
    let path = std::env::temp_dir().join(format!(
        "vesting-{}.sqlite",
        hex::encode(fort_crypto::random_bytes::<16>().unwrap())
    ));
    let init_db = Arc::new(SqliteStateProvider::open(&path).unwrap());
    init_db.commit_batch(batch).unwrap();
    // Initialize FortitudeGrantsDAO at height 0 (Mainnet 4134 enforces timelockMs >= 7d) so Roles 1..=4 can atomically call fundPool(pool_id).
    let mut init_payload = Vec::with_capacity(4 + 8 + 8 + 8 + 2 + 2);
    init_payload.extend_from_slice(&INIT_SELECTOR);
    init_payload.extend_from_slice(&4134u64.to_le_bytes());
    init_payload.extend_from_slice(&(7 * 86_400_000u64).to_le_bytes());
    init_payload.extend_from_slice(&(7 * 86_400_000u64).to_le_bytes());
    init_payload.extend_from_slice(&1500u16.to_le_bytes());
    init_payload.extend_from_slice(&5500u16.to_le_bytes());
    let init_res = vm
        .execute_contract(
            prep_dao.code_hash,
            &prep_dao.component_bytes,
            ChainCallContext {
                block_height: 0,
                block_timestamp: start,
                tx_hash: sha3_256(b"fort:4134:vesting-test:dao-init"),
                caller_tag: [0x11; 32],
                contract_address: dao_contract,
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            init_payload,
            2_000_000,
            StateSnapshot::from_provider(init_db.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(init_res.status.is_success(), "DAO init failed: {:?}", init_res.status);
    init_db.commit_batch(init_res.write_batch.unwrap()).unwrap();
    drop(init_db);

    for i in 0..5usize {
        let address = vesting_contract_address_for_chain(4134, i as u8);
        let cap = CAPS[i];
        let term = term_ms(i as u8).unwrap();
        let mut released = if i == 0 {
            ROLE0_INITIAL_RELEASE_FORT
        } else {
            0
        };
        let first_release_check = if i == 0 { start + 1 } else { start };
        for (step, (time, name, allowance, success)) in [
            (start - 1, "claimable()", cap, false || i > 0),
            (first_release_check, "release()", 0, false),
            (start, "release(address)", cap, false),
            (start, "claimable()", cap, true),
            (start, "release()", cap, true),
            (start, "release()", cap, true),
            (start + 1, "release()", cap, true),
            (start + term / 2, "release()", cap, true),
            (start + term - 1, "release()", cap, true),
            (start + term, "release()", cap, true),
            (start + term + 1, "release()", cap, true),
        ]
        .into_iter()
        .enumerate()
        {
            // Re-open on every invocation to test durable release and replay semantics.
            let db = Arc::new(SqliteStateProvider::open(&path).unwrap());
            let config = db.get_storage(&address, CONFIG).unwrap().unwrap();
            if i == 0 {
                assert_eq!(config.len(), 1610);
                assert_eq!(config[9..41], grexie.spend_pk);
                assert_eq!(config[41], grexie.kem_alg.to_byte());
                assert_eq!(config[42..], grexie.viewing_ek);
            } else {
                assert_eq!(config.len(), 42);
                assert_eq!(config[0], i as u8);
                assert_eq!(&config[9..41], dao_contract.as_bytes());
                assert_eq!(config[41], i as u8);
            }
            let mut account = db.get_account(&address).unwrap().unwrap();
            assert_eq!(account.balance, cap - released);
            let res = vm
                .execute_contract(
                    hash,
                    code,
                    ChainCallContext {
                        block_height: step as u64,
                        block_timestamp: time,
                        tx_hash: sha3_256(&[i as u8, step as u8]),
                        caller_tag: [step as u8; 32],
                        contract_address: address,
                        attached_value_commitment: [0; 32],
                        disclosed_value: None,
                        has_mode_b_deposit: false,
                    },
                    fip4_selector(name).to_vec(),
                    10_000_000,
                    StateSnapshot::from_provider(db.clone()),
                    AccessScope::Unrestricted,
                    allowance.min(account.balance),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status.is_success(),
                success,
                "role {i} step {step}: {:?}",
                res.status
            );
            if !success {
                assert!(res.write_batch.is_none());
                assert_eq!(res.emitted_value_total, 0);
                assert_eq!(res.vesting_forwarded_total, 0);
                continue;
            }
            let due = vested(i as u8, start, time)
                .unwrap()
                .saturating_sub(released);
            let VmStatus::Success(out) = res.status else {
                unreachable!()
            };
            assert_eq!(out, due.to_le_bytes());
            let paid = if name == "release()" { due } else { 0 };
            let mut updates = res.write_batch.unwrap();
            if i == 0 {
                assert_eq!(res.emitted_value_total, paid);
                assert_eq!(res.vesting_forwarded_total, 0);
                assert_eq!(updates.new_notes.len(), usize::from(paid > 0));
            } else {
                assert_eq!(res.emitted_value_total, 0);
                assert_eq!(res.vesting_forwarded_total, paid);
                assert_eq!(updates.new_notes.len(), 0);
            }
            // Apply the scheduler's balance debit in the same atomic state batch.
            account.balance -= paid;
            updates.accounts.insert(address, account);
            db.commit_batch(updates).unwrap();
            released += paid;
            assert_eq!(
                db.get_storage(&address, RELEASED).unwrap().unwrap(),
                released.to_le_bytes()
            );
        }
        assert_eq!(released, cap);
    }
    let final_db = SqliteStateProvider::open(&path).unwrap();
    assert_eq!(
        final_db
            .get_custody_state(&dao_contract)
            .unwrap()
            .unwrap()
            .custody_balance,
        30_000_000 * FORT,
        "Roles 1..=4 must have forwarded all 30,000,000 FORT into FortitudeGrantsDAO custody"
    );
    drop(final_db);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn grexie_sale_uses_only_released_initial_inventory() {
    use MainnetTreasury::*;
    let first = GenesisInventory { released: ROLE0_INITIAL_RELEASE_FORT, other_committed: 0, sold_or_reserved: 0 };
    let available = |ledger: GenesisInventory, amount| ledger.remaining_after(4134,GrexieTreasury,10,10,amount);
    let cap = GREXIE_PRIVATE_SALE_CAP;
    assert_eq!(cap, 400_000 * FORT);
    assert_eq!(ROLE0_INITIAL_RELEASE_FORT, 350_000 * FORT);
    assert_eq!(GREXIE_POOLS_TOTAL_CAP, 2_000_000 * FORT);
    assert_eq!(CAPS.iter().sum::<u128>() + GREXIE_POOLS_TOTAL_CAP, 40_000_000 * FORT);
    let max_initial = cap.min(ROLE0_INITIAL_RELEASE_FORT);
    assert_eq!(max_initial, 350_000 * FORT);
    assert_eq!(available(first, max_initial).unwrap(), 0);
    assert!(available(first, max_initial + 1).is_err());
    assert!(available(GenesisInventory{released:0,..first},1).is_err());
    assert!(available(GenesisInventory{released:first.released+1,..first},0).is_err());
    assert!(available(GenesisInventory{sold_or_reserved:1,..first},max_initial).is_err());
    assert!(available(GenesisInventory{other_committed:1,..first},max_initial).is_err());
    assert!(available(GenesisInventory{sold_or_reserved:u128::MAX,..first},1).is_err());
    for role in [CommunityAdoption,EcosystemGrants,SecurityResearch] {
        assert!(first.remaining_after(4134,role,10,10,1).is_err());
    }
    for id in [4080,4314] {
        assert!(first.remaining_after(id,GrexieTreasury,10,10,1).is_err());
    }
    assert!(first.remaining_after(4134,GrexieTreasury,10,9,1).is_err());
    let mature=GenesisInventory {released:CAPS[0], other_committed:50_000*FORT,..first};
    assert_eq!(mature.remaining_after(4134,GrexieTreasury,10,10+TERM_MS,0).unwrap(),300_000*FORT);
}
