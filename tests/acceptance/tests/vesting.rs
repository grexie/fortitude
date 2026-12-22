use fort_crypto::{fip4_selector, sha3_256};
use fort_state::{
    treasury::*, vesting::*, AccessScope, SqliteStateProvider, StateProvider, StateSnapshot,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

#[tokio::test]
async fn four_immutable_fort_vesting_contracts() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/treasury-vesting/target/wasm32-wasip2/release/treasury_vesting.wasm"
    ))
    .expect("build examples/treasury-vesting per README");
    let vm = FortVm::with_defaults().unwrap();
    let prepared = vm.prepare_contract_onchain(&bytes).unwrap();
    let code = &prepared.component_bytes;
    let hash = prepared.code_hash;
    let start = 1_900_000_000_000;
    assert!(vesting_genesis(4080, start, code, hash).is_err());
    assert!(vesting_genesis(4134, start, code, [0; 32]).is_err());
    let batch = vesting_genesis(4134, start, code, hash).unwrap();
    assert_eq!(batch.accounts.len(), 4);
    assert_eq!(
        batch.accounts.values().map(|a| a.balance).sum::<u128>(),
        40_000_000 * FORT
    );
    let path = std::env::temp_dir().join(format!(
        "vesting-{}.sqlite",
        hex::encode(fort_crypto::random_bytes::<16>().unwrap())
    ));
    SqliteStateProvider::open(&path)
        .unwrap()
        .commit_batch(batch)
        .unwrap();
    use MainnetTreasury::*;
    for (i, role) in [
        GrexieTreasury,
        EcosystemGrants,
        CommunityAdoption,
        SecurityResearch,
    ]
    .into_iter()
    .enumerate()
    {
        let address = vesting_contract_address(i as u8);
        let recipient = role.recipient().unwrap();
        let cap = CAPS[i];
        let mut released = 0;
        for (step, (time, name, allowance, success)) in [
            (start - 1, "claimable()", cap, true),
            (start, "release()", 0, false),
            (start, "release(address)", cap, false),
            (start, "claimable()", cap, true),
            (start, "release()", cap, true),
            (start, "release()", cap, true),
            (start + 1, "release()", cap, true),
            (start + TERM_MS / 2, "release()", cap, true),
            (start + TERM_MS - 1, "release()", cap, true),
            (start + TERM_MS, "release()", cap, true),
            (start + TERM_MS + 1, "release()", cap, true),
        ]
        .into_iter()
        .enumerate()
        {
            // Re-open on every invocation to test durable release and replay semantics.
            let db = Arc::new(SqliteStateProvider::open(&path).unwrap());
            let config = db.get_storage(&address, CONFIG).unwrap().unwrap();
            assert_eq!(config[9..41], recipient.spend_pk);
            assert_eq!(config[41..], recipient.viewing_ek);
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
                "{role:?} step {step}: {:?}",
                res.status
            );
            if !success {
                assert!(res.write_batch.is_none());
                assert_eq!(res.emitted_value_total, 0);
                continue;
            }
            let due = vested(i as u8, start, time).unwrap() - released;
            let VmStatus::Success(out) = res.status else {
                unreachable!()
            };
            assert_eq!(out, due.to_le_bytes());
            let paid = if name == "release()" { due } else { 0 };
            assert_eq!(res.emitted_value_total, paid);
            let mut updates = res.write_batch.unwrap();
            assert_eq!(updates.new_notes.len(), usize::from(paid > 0));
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
    std::fs::remove_file(path).unwrap();
}

#[test]
fn grexie_sale_uses_only_released_initial_inventory() {
    use MainnetTreasury::*;
    let first = GenesisInventory { released: 1_000_000 * FORT, other_committed: 0, sold_or_reserved: 0 };
    let available = |ledger: GenesisInventory, amount| ledger.remaining_after(4134,GrexieTreasury,10,10,amount);
    let cap = GREXIE_PRIVATE_SALE_CAP;
    assert_eq!(cap, 400_000 * FORT);
    assert_eq!(CAPS[0]/10 - cap,600_000 * FORT);
    assert_eq!(CAPS.iter().sum::<u128>(),40_000_000 * FORT);
    assert_eq!(available(first,cap).unwrap(),0);
    assert!(available(first,cap+1).is_err());
    assert!(available(GenesisInventory{released:0,..first},1).is_err());
    assert!(available(GenesisInventory{released:first.released+1,..first},0).is_err());
    assert!(available(GenesisInventory{sold_or_reserved:1,..first},cap).is_err());
    assert!(available(GenesisInventory{other_committed:600_000*FORT+1,..first},cap).is_err());
    assert!(available(GenesisInventory{sold_or_reserved:u128::MAX,..first},1).is_err());
    for role in [CommunityAdoption,EcosystemGrants,SecurityResearch] {
        assert!(first.remaining_after(4134,role,10,10,1).is_err());
    }
    for id in [4080,4314] {
        assert!(first.remaining_after(id,GrexieTreasury,10,10,1).is_err());
    }
    assert!(first.remaining_after(4134,GrexieTreasury,10,9,1).is_err());
    let mature=GenesisInventory {released:CAPS[0], other_committed:700_000*FORT,..first};
    assert_eq!(mature.remaining_after(4134,GrexieTreasury,10,10+TERM_MS,0).unwrap(),300_000*FORT);
}
