use forc::{compile_for, compile_source, StorageTarget};
use fort_crypto::{fip4_selector, Address};
use fort_state::{AccessScope, SqliteStateProvider, StateProvider, StateSnapshot};
use fort_vm::{slots::mapping_slot, ChainCallContext, FortVm, PreparedContract, VmStatus};
use std::sync::Arc;

struct Fixture {
    vm: FortVm,
    code: PreparedContract,
    db: Arc<SqliteStateProvider>,
}
const ADDR: Address = Address([71; 32]);
fn word(n: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}
fn wire(n: u64) -> [u8; 32] {
    let mut w = word(n);
    w.reverse();
    w
}
fn string(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_le_bytes()[..], b].concat()
}
impl Fixture {
    fn new(source: &str) -> Self {
        Self::new_for_protocol(source, 7)
    }
    fn new_v13(source: &str) -> Self {
        Self::new_for_protocol(source, 13)
    }
    fn new_for_protocol(source: &str, protocol_version: u32) -> Self {
        let compiled = compile_for(source, None, StorageTarget::Slots).unwrap();
        assert!(compiled.wat.contains("solid:chain-state/slots@"));
        assert!(!compiled.wat.contains("solid:chain-state/kv@"));
        let legacy = compile_source(source, None).unwrap();
        assert_eq!(
            serde_json::to_value(&compiled.abi).unwrap(),
            serde_json::to_value(&legacy.abi).unwrap()
        );
        let old = FortVm::with_defaults().unwrap();
        let vm = old.for_protocol(protocol_version);
        let code = vm
            .prepare_contract_onchain(&compiled.component_wasm)
            .unwrap();
        assert!(old
            .prepare_contract_onchain(&compiled.component_wasm)
            .is_err());
        let db = Arc::new(SqliteStateProvider::open_in_memory().unwrap());
        Self { vm, code, db }
    }
    fn get(&self, key: [u8; 32]) -> Option<Vec<u8>> {
        self.db.get_storage(&ADDR, &key).unwrap()
    }
    async fn run(&self, tag: u8, sig: &str, params: &[&[u8]], fuel: u64) -> VmStatus {
        let mut data = fip4_selector(sig).to_vec();
        data.extend(params.concat());
        let result = self
            .vm
            .execute_contract(
                self.code.code_hash,
                &self.code.component_bytes,
                ChainCallContext {
                    block_height: 1,
                    block_timestamp: 1,
                    tx_hash: [0; 32],
                    caller_tag: [tag; 32],
                    contract_address: ADDR,
                    attached_value_commitment: [0; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                },
                data,
                fuel,
                StateSnapshot::from_provider(self.db.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .unwrap();
        if result.status.is_success() {
            let batch = result.write_batch.unwrap();
            if sig.starts_with("transfer") || sig.starts_with("approve") {
                assert_eq!(result.events.len(), 1);
                assert_eq!(result.events[0].len(), 123);
                assert!(batch.storage.len() <= 3);
                assert!(result.fuel_consumed < 100_000);
            }
            println!(
                "{sig} fuel={} writes={}",
                result.fuel_consumed,
                batch.storage.len()
            );
            self.db.commit_batch(batch).unwrap();
        } else {
            assert!(result.events.is_empty());
            assert!(result.write_batch.is_none());
        }
        result.status
    }
    async fn ok(&self, tag: u8, sig: &str, params: &[&[u8]]) -> Vec<u8> {
        match self.run(tag, sig, params, 2_000_000).await {
            VmStatus::Success(v) => v,
            fail => panic!("{sig}: {fail:?}"),
        }
    }
}
#[tokio::test]
async fn token_abi_storage_and_atomicity() {
    let f = Fixture::new_v13(include_str!("../../../examples/forlica/FRC20.for"));
    let t = |b: u8| fort_crypto::derive_tag40([b; 32], 4314, ADDR);
    let t1 = t(1);
    let t2 = t(2);
    let t3 = t(3);
    let name = string(b"Example");
    let symbol = string(b"EX");
    let url = string(&[9; 65]);
    let sig = "init(string,string,u8,string,uint256,tag40)";
    let params: &[&[u8]] = &[&name, &symbol, &[18], &url, &wire(1000), &t1];
    f.ok(1, sig, params).await;
    assert!(matches!(
        f.run(2, sig, params, 1_000_000).await,
        VmStatus::Reverted(_)
    ));
    assert_eq!(f.ok(1, "name()", &[]).await, name);
    assert_eq!(f.ok(1, "iconUrl()", &[]).await, url);
    assert_eq!(f.ok(1, "decimals()", &[]).await, [18]);
    assert_eq!(f.ok(1, "totalSupply()", &[]).await, wire(1000));
    assert_eq!(f.get(word(4)).unwrap(), word(1000));
    let a = mapping_slot([1; 32], word(5));
    let b = mapping_slot([2; 32], word(5));
    let allowance = mapping_slot([3; 32], mapping_slot([1; 32], word(6)));
    assert_eq!(f.get(a).unwrap(), word(1000));
    assert_eq!(f.get(b), None);
    assert_eq!(
        f.ok(1, "transfer(tag40,uint256)", &[&t2, &wire(200)])
            .await,
        [1]
    );
    f.ok(1, "approve(tag40,uint256)", &[&t3, &wire(800)])
        .await;
    assert_eq!(f.get(allowance).unwrap(), word(800));
    assert_eq!(
        f.ok(1, "allowance(tag40,tag40)", &[&t1, &t3])
            .await,
        wire(800)
    );
    let before = f.db.state_roots().unwrap();
    let transfer = "transferFrom(tag40,tag40,uint256)";
    let spend: &[&[u8]] = &[&t1, &t2, &wire(800)];
    assert!(matches!(
        f.run(4, transfer, spend, 500000).await,
        VmStatus::Reverted(_)
    ));
    assert_eq!(f.run(3, transfer, spend, 12000).await, VmStatus::OutOfFuel);
    assert_eq!(f.db.state_roots().unwrap(), before);
    f.ok(3, transfer, spend).await;
    assert_eq!(f.get(a), None);
    assert_eq!(f.get(allowance), None);
    assert_eq!(f.get(b).unwrap(), word(1000));
    assert_eq!(f.ok(1, "balanceOf(tag40)", &[&t1]).await, wire(0));
    assert_eq!(f.ok(1, "balanceOf(tag40)", &[&t2]).await, wire(1000));
    assert!(f.db.get_storage(&ADDR, b"m:supply").unwrap().is_none());
}
#[tokio::test]
async fn packed_fields_nested_keys_and_long_tail_cleanup() {
    let f = Fixture::new(
        r#"contract Layout {
        uint8 public a;
        uint16 public b;
        bytes public data;
        mapping(uint16 => mapping(bytes4 => uint256)) public map;
        function set(uint8 x, uint16 y, bytes memory z) external { a=x; b=y; data=z; }
        function put(uint16 i, bytes4 j, uint256 v) external { map[i][j]=v; }
    }"#,
    );
    for n in [31, 32, 33, 65, 32, 1, 0] {
        let data = string(&vec![4; n]);
        f.ok(1, "set(u8,u16,bytes)", &[&[9], &[0xcd, 0xab], &data])
            .await;
        assert_eq!(f.get(word(0)).unwrap(), word(0xabcd09));
        assert_eq!(f.ok(1, "data()", &[]).await, data);
        let mut root = word(0);
        if n < 32 {
            root[..n].fill(4);
            root[31] = (n * 2) as u8;
        } else {
            root = word((2 * n + 1) as u64);
        }
        assert_eq!(f.get(word(1)).unwrap_or(vec![0; 32]), root);
        // Solidity keccak256(abi.encode(uint256(1)))
        let mut key: [u8; 32] =
            hex::decode("b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6")
                .unwrap()
                .try_into()
                .unwrap();
        for i in 0..3 {
            assert_eq!(f.get(key).is_some(), n >= 32 && i * 32 < n);
            key[31] += 1;
        }
    }
    let mut j = [0; 32];
    j[..4].copy_from_slice(&[1, 2, 3, 4]);
    let key = mapping_slot(j, mapping_slot(word(0xabcd), word(2)));
    f.ok(
        1,
        "put(u16,bytes4,uint256)",
        &[&[0xcd, 0xab], &j[..4], &wire(1234)],
    )
    .await;
    assert_eq!(f.get(key).unwrap(), word(1234));
    assert_eq!(
        f.ok(1, "map(u16,bytes4)", &[&[0xcd, 0xab], &j[..4]]).await,
        wire(1234)
    );
}
#[test]
fn reject_unsupported_or_ambiguous_storage() {
    for s in [
        "uint256 a; bool a;",
        "mapping(uint256[] => uint256) m;",
        "f64 a;",
    ] {
        assert!(compile_for(&format!("contract C {{ {s} }}"), None, StorageTarget::Slots).is_err());
    }
    // v0.8.0: dynamic mapping keys and storage dynamic arrays are now supported cleanly in Slots mode!
    for ok_s in [
        "mapping(string => uint256) m;",
        "uint256[] a;",
    ] {
        assert!(compile_for(&format!("contract C {{ {ok_s} }}"), None, StorageTarget::Slots).is_ok());
    }
}

#[test]
fn receipt_commitments_match_client_vectors() {
    let mut r = fort_node::TxReceipt {
        tx_hash: [9; 32],
        block_height: 42,
        tx_index: 3,
        success: true,
        status: "Success".into(),
        fuel_consumed: 123,
        gas_paid: 0,
        base_fee_burned: 0,
        priority_tip: 0,
        deployed_contract: None,
        output: vec![1],
        events: vec![],
    };
    assert!(!serde_json::to_string(&r).unwrap().contains("events"));
    assert_eq!(
        hex::encode(r.digest()),
        "cdc45e285383c752ef4e6ce8440f7d951003096a68c674781f62159a4a6018e1"
    );
    r.events = vec![vec![2, 3], vec![4]];
    assert_eq!(
        hex::encode(r.digest()),
        "7fd086956465f2792544dcde34b2cb6b4a404cde1d3b728c975dd2a60589d532"
    );
}

#[tokio::test]
async fn oversized_and_reverted_events_are_discarded() {
    let f = Fixture::new(
        r#"contract Events {
        event Mark(bytes value);
        uint256 public writes;
        function send(bytes memory data) external { writes=1; emit Mark(data); }
        function cancel(bytes memory data) external { writes=1; emit Mark(data); revert("cancel"); }
    }"#,
    );
    let before = f.db.state_roots().unwrap();
    assert!(!f
        .run(1, "send(bytes)", &[&string(&[1; 4096])], 2_000_000)
        .await
        .is_success());
    assert!(matches!(
        f.run(1, "cancel(bytes)", &[&string(b"ok")], 2_000_000)
            .await,
        VmStatus::Reverted(_)
    ));
    assert_eq!(f.db.state_roots().unwrap(), before);
}
