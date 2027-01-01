//! End-to-end integration tests for Fortitude v0.7.0 Epic 5:
//! - `FIP-1967` Forlica stdlib (`Initializable`, `UUPSUpgradeable`, `UUPSProxy`, `TransparentProxy`)
//!   + `forc check-upgrade` (`layout::check_upgrade_layout`)
//! - `FIP-4337` Post-Quantum Account Abstraction (`AAAccount` session keys & timelocked recovery)
//! - Draft Public FRCs (`FRC-721` `0x7e275a3a`, `FRC-1155` `0x08726523`, `FRC-4626` `0x8f78cd9b`)
//!   all compiling cleanly under `--storage slots` within the `64 KiB` deployment cap.

use forc::layout::check_upgrade_layout;
use forc::{compile_for, StorageTarget};
use fort_crypto::{derive_tag40, fip4_selector, sha3_256, Address};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

const INITIALIZABLE_FOR: &str = include_str!("../../../examples/forlica/stdlib/Initializable.for");
const UUPS_FOR: &str = include_str!("../../../examples/forlica/stdlib/UUPSUpgradeable.for");
const TRANSPARENT_FOR: &str = include_str!("../../../examples/forlica/stdlib/TransparentProxy.for");
const AA_ACCOUNT_FOR: &str = include_str!("../../../examples/forlica/AAAccount.for");
const FRC721_FOR: &str = include_str!("../../../examples/forlica/FRC721.for");
const FRC1155_FOR: &str = include_str!("../../../examples/forlica/FRC1155.for");
const FRC4626_FOR: &str = include_str!("../../../examples/forlica/FRC4626.for");

const MAX_DEPLOY_BYTES: usize = 65_536;

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn decode_u256(b: &[u8]) -> u128 {
    assert_eq!(b.len(), 32, "expected 32-byte uint256, got {}", b.len());
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u16).to_le_bytes());
    buf.extend_from_slice(b);
}

fn push_b40_array(buf: &mut Vec<u8>, items: &[[u8; 40]]) {
    buf.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for it in items {
        buf.extend_from_slice(it);
    }
}

fn push_b32_array(buf: &mut Vec<u8>, items: &[[u8; 32]]) {
    buf.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for it in items {
        buf.extend_from_slice(it);
    }
}

fn find_iface<'a>(ids: &'a [(String, String)], name: &str) -> Option<&'a str> {
    ids.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

async fn exec_call(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    contract_addr: Address,
    code_hash: [u8; 32],
    component_bytes: &[u8],
    caller: [u8; 32],
    block_height: u64,
    payload: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let ctx = ChainCallContext {
        block_height,
        block_timestamp: 1_780_000_000_000 + block_height * 2_000,
        tx_hash: sha3_256(&payload),
        caller_tag: caller,
        contract_address: contract_addr,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            component_bytes,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("vm execute");
    match res.status {
        VmStatus::Success(out) => {
            if let Some(batch) = res.write_batch {
                provider.commit_batch(batch).unwrap();
            }
            Ok(out)
        }
        other => Err(format!("{other:?}")),
    }
}

#[test]
fn epic5_all_contracts_compile_under_64k_with_exact_frc165_ids_and_upgrade_diff() {
    let cases = [
        ("Initializable", INITIALIZABLE_FOR, Some("Initializable")),
        ("UUPSProxy", UUPS_FOR, Some("UUPSProxy")),
        ("UUPSUpgradeable", UUPS_FOR, Some("UUPSUpgradeable")),
        ("TransparentProxy", TRANSPARENT_FOR, Some("TransparentProxy")),
        ("AAAccount", AA_ACCOUNT_FOR, Some("AAAccount")),
        ("FRC721", FRC721_FOR, Some("FRC721")),
        ("FRC1155", FRC1155_FOR, Some("FRC1155")),
        ("FRC4626", FRC4626_FOR, Some("FRC4626")),
    ];
    for (label, src, name) in cases {
        let out = compile_for(src, name, StorageTarget::Slots)
            .unwrap_or_else(|e| panic!("compile {label} failed: {e:#}"));
        assert!(
            out.component_wasm.len() <= MAX_DEPLOY_BYTES,
            "{label} component_wasm {} exceeds 64 KiB cap",
            out.component_wasm.len()
        );
        if label == "FRC721" {
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC721"), Some("0xa5c4de59"));
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC165"), Some("0x80ada41b"));
        } else if label == "FRC1155" {
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC1155"), Some("0x00fa2733"));
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC165"), Some("0x80ada41b"));
        } else if label == "FRC4626" {
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC4626"), Some("0xa9c00f7e"));
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC20"), Some("0x4b0d7034"));
            assert_eq!(find_iface(&out.abi.interface_ids, "IFRC165"), Some("0x80ada41b"));
        }
    }

    // Verify `forc check-upgrade` (`check_upgrade_layout`) rules:
    let v1 = compile_for(
        r#"pragma forlica ^0.1.0; contract V1 { uint64 public ver; uint256 public total; }"#,
        None,
        StorageTarget::Slots,
    )
    .unwrap();
    let v2_ok = compile_for(
        r#"pragma forlica ^0.1.0; contract V2 { uint64 public ver; uint256 public total; tag32 public treasury; }"#,
        None,
        StorageTarget::Slots,
    )
    .unwrap();
    assert!(check_upgrade_layout(&v1.layout, &v2_ok.layout).is_empty());

    let v2_shifted = compile_for(
        r#"pragma forlica ^0.1.0; contract V2Bad { uint64 public ver; uint256 public inserted; uint256 public total; }"#,
        None,
        StorageTarget::Slots,
    )
    .unwrap();
    assert!(!check_upgrade_layout(&v1.layout, &v2_shifted.layout).is_empty());

    let v2_retyped = compile_for(
        r#"pragma forlica ^0.1.0; contract V2Type { uint128 public ver; uint256 public total; }"#,
        None,
        StorageTarget::Slots,
    )
    .unwrap();
    assert!(!check_upgrade_layout(&v1.layout, &v2_retyped.layout).is_empty());

    let v2_removed = compile_for(
        r#"pragma forlica ^0.1.0; contract V2Rem { uint64 public ver; }"#,
        None,
        StorageTarget::Slots,
    )
    .unwrap();
    assert!(!check_upgrade_layout(&v1.layout, &v2_removed.layout).is_empty());

    // [AUDIT-L01] Overlapping hand-constructed appended slot is caught defensively.
    let mut bad_extra = v1.layout.clone();
    bad_extra.push(forc::layout::Field {
        name: "overlap".into(),
        slot: 0,
        offset: 0,
        ty: "uint64".into(),
    });
    assert!(!check_upgrade_layout(&v1.layout, &bad_extra).is_empty());
}

#[tokio::test]
async fn epic5_frc721_frc1155_frc4626_live_vm_execution() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let charlie = [0x33u8; 32];

    // 1. FRC-721: deploy, init, mint, approve, transferFrom, unauthorized revert, supportsInterface
    let c721 = compile_for(FRC721_FOR, Some("FRC721"), StorageTarget::Slots).unwrap();
    let p721 = vm.prepare_contract(&c721.solid_bytes).unwrap();
    let addr721 = Address([0x71; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p721.code_hash, p721.component_bytes.clone());
    b.accounts.insert(addr721, Account { code_hash: Some(p721.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let mut init721 = Vec::from(fip4_selector("init(string,string,string)"));
    push_str(&mut init721, "FortNFT");
    push_str(&mut init721, "FNFT");
    push_str(&mut init721, "https://fortitude.grexie.com/nft.svg");
    exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, alice, 1, init721)
        .await
        .expect("init721");

    let a721 = derive_tag40(alice, 4314, addr721);
    let b721 = derive_tag40(bob, 4314, addr721);
    let c721_t = derive_tag40(charlie, 4314, addr721);

    let mut mint721 = Vec::from(fip4_selector("mint(tag40,uint256,string)"));
    mint721.extend_from_slice(&a721);
    mint721.extend_from_slice(&u256_le(42));
    push_str(&mut mint721, "ipfs://fort-42");
    exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, alice, 2, mint721)
        .await
        .expect("mint721");

    // Unauthorized transfer by charlie MUST revert
    let mut bad_xfer = Vec::from(fip4_selector("transferFrom(tag40,tag40,uint256)"));
    bad_xfer.extend_from_slice(&a721);
    bad_xfer.extend_from_slice(&b721);
    bad_xfer.extend_from_slice(&u256_le(42));
    assert!(
        exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, charlie, 3, bad_xfer.clone())
            .await
            .is_err()
    );

    // Approve charlie then transferFrom succeeds
    let mut appr = Vec::from(fip4_selector("approve(tag40,uint256)"));
    appr.extend_from_slice(&c721_t);
    appr.extend_from_slice(&u256_le(42));
    exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, alice, 4, appr)
        .await
        .expect("approve721");
    exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, charlie, 5, bad_xfer)
        .await
        .expect("transferFrom721");
    let mut owner_q = Vec::from(fip4_selector("ownerOf(uint256)"));
    owner_q.extend_from_slice(&u256_le(42));
    let owner_res = exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, alice, 6, owner_q.clone())
        .await
        .expect("ownerOf");
    assert_eq!(owner_res, b721);

    // `[FRC-009]` safeTransferFrom(bob, charlie_eoa, 42, "") succeeds WITHOUT calling onFRC721Received
    let mut safe_empty = Vec::from(fip4_selector("safeTransferFrom(tag40,tag40,uint256,bytes)"));
    safe_empty.extend_from_slice(&b721);
    safe_empty.extend_from_slice(&c721_t);
    safe_empty.extend_from_slice(&u256_le(42));
    push_bytes(&mut safe_empty, &[]);
    assert_eq!(
        exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, bob, 7, safe_empty)
            .await
            .expect("safeTransferFrom with empty data to EOA"),
        vec![1u8]
    );
    assert_eq!(
        exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, charlie, 7, owner_q)
            .await
            .expect("ownerOf after safeTransferFrom"),
        c721_t
    );

    // Non-empty data triggers onFRC721Received callback and reverts when target is an EOA (no code)
    let mut safe_nonempty = Vec::from(fip4_selector("safeTransferFrom(tag40,tag40,uint256,bytes)"));
    safe_nonempty.extend_from_slice(&c721_t);
    safe_nonempty.extend_from_slice(&b721);
    safe_nonempty.extend_from_slice(&u256_le(42));
    push_bytes(&mut safe_nonempty, b"cb");
    assert!(
        exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, charlie, 8, safe_nonempty)
            .await
            .is_err(),
        "safeTransferFrom with non-empty data to EOA must fail callback"
    );

    // supportsInterface(0xa5c4de59) == true
    let mut sup = Vec::from(fip4_selector("supportsInterface(bytes4)"));
    sup.extend_from_slice(&[0xa5, 0xc4, 0xde, 0x59]);
    assert_eq!(
        exec_call(&provider, &vm, addr721, p721.code_hash, &p721.component_bytes, alice, 7, sup)
            .await
            .expect("supportsInterface"),
        vec![1u8]
    );

    // 2. FRC-1155: mint two IDs, balanceOfBatch, safeBatchTransferFrom + atomic revert
    let c1155 = compile_for(FRC1155_FOR, Some("FRC1155"), StorageTarget::Slots).unwrap();
    let p1155 = vm.prepare_contract(&c1155.solid_bytes).unwrap();
    let addr1155 = Address([0x55; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p1155.code_hash, p1155.component_bytes.clone());
    b.accounts.insert(addr1155, Account { code_hash: Some(p1155.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let mut init1155 = Vec::from(fip4_selector("init(string)"));
    push_str(&mut init1155, "https://fortitude.grexie.com/1155/");
    exec_call(&provider, &vm, addr1155, p1155.code_hash, &p1155.component_bytes, alice, 1, init1155)
        .await
        .expect("init1155");
    let a1155 = derive_tag40(alice, 4314, addr1155);
    let b1155 = derive_tag40(bob, 4314, addr1155);
    for (id, amt) in [(1u128, 100u128), (2u128, 50u128)] {
        let mut m = Vec::from(fip4_selector("mint(tag40,uint256,uint256,string)"));
        m.extend_from_slice(&a1155);
        m.extend_from_slice(&u256_le(id));
        m.extend_from_slice(&u256_le(amt));
        push_str(&mut m, "uri");
        exec_call(&provider, &vm, addr1155, p1155.code_hash, &p1155.component_bytes, alice, 2, m)
            .await
            .expect("mint1155");
    }
    // Atomic revert test: item 0 succeeds (10 <= 100) but item 1 fails (999 > 50) -> item 0 MUST NOT move!
    let mut bad_batch = Vec::from(fip4_selector("safeBatchTransferFrom(tag40,tag40,uint256[],uint256[],bytes)"));
    bad_batch.extend_from_slice(&a1155);
    bad_batch.extend_from_slice(&b1155);
    push_b32_array(&mut bad_batch, &[u256_le(1), u256_le(2)]);
    push_b32_array(&mut bad_batch, &[u256_le(10), u256_le(999)]);
    push_bytes(&mut bad_batch, &[]);
    assert!(
        exec_call(&provider, &vm, addr1155, p1155.code_hash, &p1155.component_bytes, alice, 3, bad_batch)
            .await
            .is_err()
    );
    // Valid batch transfer
    let mut ok_batch = Vec::from(fip4_selector("safeBatchTransferFrom(tag40,tag40,uint256[],uint256[],bytes)"));
    ok_batch.extend_from_slice(&a1155);
    ok_batch.extend_from_slice(&b1155);
    push_b32_array(&mut ok_batch, &[u256_le(1), u256_le(2)]);
    push_b32_array(&mut ok_batch, &[u256_le(40), u256_le(15)]);
    push_bytes(&mut ok_batch, &[]);
    exec_call(&provider, &vm, addr1155, p1155.code_hash, &p1155.component_bytes, alice, 4, ok_batch)
        .await
        .expect("ok_batch");
    let mut q_batch = Vec::from(fip4_selector("balanceOfBatch(tag40[],uint256[])"));
    push_b40_array(&mut q_batch, &[a1155, b1155, a1155, b1155]);
    push_b32_array(&mut q_batch, &[u256_le(1), u256_le(1), u256_le(2), u256_le(2)]);
    let q_res = exec_call(&provider, &vm, addr1155, p1155.code_hash, &p1155.component_bytes, alice, 5, q_batch)
        .await
        .expect("balanceOfBatch");
    assert_eq!(u16::from_le_bytes(q_res[0..2].try_into().unwrap()), 4);
    assert_eq!(decode_u256(&q_res[2..34]), 60);
    assert_eq!(decode_u256(&q_res[34..66]), 40);
    assert_eq!(decode_u256(&q_res[66..98]), 35);
    assert_eq!(decode_u256(&q_res[98..130]), 15);

    // 3. FRC-4626: deposit, yield accrual, vault-favoring rounding on mint/withdraw, redeem
    let c4626 = compile_for(FRC4626_FOR, Some("FRC4626"), StorageTarget::Slots).unwrap();
    let p4626 = vm.prepare_contract(&c4626.solid_bytes).unwrap();
    let addr4626 = Address([0x46; 32]);
    let asset_addr = Address([0x99; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p4626.code_hash, p4626.component_bytes.clone());
    b.accounts.insert(addr4626, Account { code_hash: Some(p4626.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let mut init4626 = Vec::from(fip4_selector("init(string,string,u8,string,address)"));
    push_str(&mut init4626, "FortVault");
    push_str(&mut init4626, "fvFORT");
    init4626.push(18);
    push_str(&mut init4626, "https://fortitude.grexie.com/vault.svg");
    init4626.extend_from_slice(asset_addr.as_bytes());
    exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, alice, 1, init4626)
        .await
        .expect("init4626");

    let a4626 = derive_tag40(alice, 4314, addr4626);
    let b4626 = derive_tag40(bob, 4314, addr4626);
    let b_asset = derive_tag40(bob, 4314, asset_addr);

    let mut dep = Vec::from(fip4_selector("deposit(uint256,tag40)"));
    dep.extend_from_slice(&u256_le(1_000));
    dep.extend_from_slice(&a4626);
    let dep_res = exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, alice, 2, dep)
        .await
        .expect("deposit");
    assert_eq!(decode_u256(&dep_res), 1_000_000);

    let mut yld = Vec::from(fip4_selector("accrueYield(uint256)"));
    yld.extend_from_slice(&u256_le(500));
    exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, alice, 3, yld)
        .await
        .expect("accrueYield");

    // Custodian mints 1000 shares for Bob: ceil(1000 * 1501 / 1001000) = 2 assets (rounded UP favoring vault!)
    let mut mnt = Vec::from(fip4_selector("mint(uint256,tag40)"));
    mnt.extend_from_slice(&u256_le(1_000));
    mnt.extend_from_slice(&b4626);
    let mnt_res = exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, alice, 4, mnt)
        .await
        .expect("mint4626");
    assert_eq!(decode_u256(&mnt_res), 2);

    // Bob redeems 1000 shares -> floor(1000 * 1503 / 1002000) = 1 asset (rounded DOWN favoring vault!)
    // Receiver MUST be asset-scoped tag40 (passing vault-scoped b4626 reverts!)
    let mut bad_red = Vec::from(fip4_selector("redeem(uint256,bytes40,tag40)"));
    bad_red.extend_from_slice(&u256_le(1_000));
    bad_red.extend_from_slice(&b4626);
    bad_red.extend_from_slice(&b4626);
    assert!(
        exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, bob, 5, bad_red)
            .await
            .is_err(),
        "redeem with vault-scoped receiver tag40 MUST revert"
    );

    let mut red = Vec::from(fip4_selector("redeem(uint256,bytes40,tag40)"));
    red.extend_from_slice(&u256_le(1_000));
    red.extend_from_slice(&b_asset);
    red.extend_from_slice(&b4626);
    let red_res = exec_call(&provider, &vm, addr4626, p4626.code_hash, &p4626.component_bytes, bob, 5, red)
        .await
        .expect("redeem4626");
    assert_eq!(decode_u256(&red_res), 1);
}

#[tokio::test]
async fn epic5_fip1967_uups_timelock_freeze_and_fip4337_aa_session_keys() {
    let vm = FortVm::with_v13_defaults().unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let admin = [0xA1u8; 32];
    let session = [0xB2u8; 32];
    let guardian = [0xC3u8; 32];
    let new_owner = [0xD4u8; 32];

    let c_uups = compile_for(UUPS_FOR, Some("UUPSUpgradeable"), StorageTarget::Slots).unwrap();
    let c_proxy = compile_for(UUPS_FOR, Some("UUPSProxy"), StorageTarget::Slots).unwrap();
    let p_uups = vm.prepare_contract(&c_uups.solid_bytes).unwrap();
    let p_proxy = vm.prepare_contract(&c_proxy.solid_bytes).unwrap();
    let uups_addr = Address([0x61; 32]);
    let uups_v2_addr = Address([0x62; 32]);
    let proxy_addr = Address([0x63; 32]);

    let mut b = StateWriteBatch::default();
    b.code.insert(p_uups.code_hash, p_uups.component_bytes.clone());
    b.code.insert(p_proxy.code_hash, p_proxy.component_bytes.clone());
    b.accounts.insert(uups_addr, Account { code_hash: Some(p_uups.code_hash), ..Default::default() });
    b.accounts.insert(uups_v2_addr, Account { code_hash: Some(p_uups.code_hash), ..Default::default() });
    b.accounts.insert(proxy_addr, Account { code_hash: Some(p_proxy.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let admin_p = derive_tag40(admin, 4314, proxy_addr);
    let session_p = derive_tag40(session, 4314, proxy_addr);
    let mut init_p = Vec::from(fort_crypto::INIT_SELECTOR);
    init_p.extend_from_slice(uups_addr.as_bytes());
    init_p.extend_from_slice(&admin_p);
    push_bytes(&mut init_p, &[]);
    exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 10, init_p)
        .await
        .expect("init proxy");

    // [AUDIT-H02] Non-admin cannot front-run UUPSUpgradeable.initialize() through UUPSProxy!
    let mut hijack_init = Vec::from(fip4_selector("initialize(tag40,uint256)"));
    hijack_init.extend_from_slice(&session_p);
    hijack_init.extend_from_slice(&u256_le(777));
    assert!(
        exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, session, 10, hijack_init)
            .await
            .is_err(),
        "attacker must not hijack UUPSProxy initialize()"
    );
    // Admin calling initialize() succeeds, and proposeUpgrade with delayBlocks == 0 MUST revert.
    let mut ok_init = Vec::from(fip4_selector("initialize(tag40,uint256)"));
    ok_init.extend_from_slice(&admin_p);
    ok_init.extend_from_slice(&u256_le(123));
    exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 10, ok_init)
        .await
        .expect("admin initialize");
    let mut prop_zero = Vec::from(fip4_selector("proposeUpgrade(address,u64)"));
    prop_zero.extend_from_slice(uups_v2_addr.as_bytes());
    prop_zero.extend_from_slice(&0u64.to_le_bytes());
    assert!(
        exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 10, prop_zero)
            .await
            .is_err(),
        "proposeUpgrade with zero delay must revert"
    );

    let mut prop = Vec::from(fip4_selector("proposeUpgrade(address,u64)"));
    prop.extend_from_slice(uups_v2_addr.as_bytes());
    prop.extend_from_slice(&5u64.to_le_bytes());
    exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 10, prop)
        .await
        .expect("proposeUpgrade");

    let exec_up = Vec::from(fip4_selector("executeUpgrade()"));
    assert!(
        exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 14, exec_up.clone())
            .await
            .is_err()
    );
    exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 15, exec_up)
        .await
        .expect("executeUpgrade");

    let frz = Vec::from(fip4_selector("freezeImplementation()"));
    exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 16, frz)
        .await
        .expect("freezeImplementation");
    let mut prop_frozen = Vec::from(fip4_selector("proposeUpgrade(address,u64)"));
    prop_frozen.extend_from_slice(uups_addr.as_bytes());
    prop_frozen.extend_from_slice(&5u64.to_le_bytes());
    assert!(
        exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 17, prop_frozen)
            .await
            .is_err(),
        "frozen UUPS must reject proposeUpgrade()"
    );
    let mut up2 = Vec::from(fip4_selector("upgradeTo(address)"));
    up2.extend_from_slice(uups_addr.as_bytes());
    assert!(
        exec_call(&provider, &vm, proxy_addr, p_proxy.code_hash, &p_proxy.component_bytes, admin, 17, up2)
            .await
            .is_err(),
        "removed instant upgradeTo() must not exist (FRC-008)"
    );

    // [AUDIT-H03] Initializable: non-deployer cannot brick uninitialized contract via disableInitializers()
    let c_init = compile_for(INITIALIZABLE_FOR, Some("Initializable"), StorageTarget::Slots).unwrap();
    let p_init = vm.prepare_contract(&c_init.solid_bytes).unwrap();
    let init_addr = Address([0x64; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p_init.code_hash, p_init.component_bytes.clone());
    b.accounts.insert(init_addr, Account { code_hash: Some(p_init.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();
    exec_call(&provider, &vm, init_addr, p_init.code_hash, &p_init.component_bytes, admin, 18, Vec::from(fip4_selector("init()")))
        .await
        .expect("init Initializable deployer");
    let dis = Vec::from(fip4_selector("disableInitializers()"));
    assert!(
        exec_call(&provider, &vm, init_addr, p_init.code_hash, &p_init.component_bytes, session, 18, dis)
            .await
            .is_err(),
        "non-deployer must not call disableInitializers()"
    );
    let mut init_after = Vec::from(fip4_selector("initialize(tag40)"));
    init_after.extend_from_slice(&derive_tag40(admin, 4314, init_addr));
    assert!(
        exec_call(&provider, &vm, init_addr, p_init.code_hash, &p_init.component_bytes, admin, 19, init_after)
            .await
            .is_err(),
        "disabled Initializable must reject initialize()"
    );

    // Deploy AAAccount (V13 contract with FIP-114 L3 call-contract & FIP-115 custody.accept)
    let vm_v13 = FortVm::with_v13_defaults().unwrap();
    let c_aa = compile_for(AA_ACCOUNT_FOR, Some("AAAccount"), StorageTarget::Slots).unwrap();
    let p_aa = vm_v13.prepare_contract(&c_aa.solid_bytes).unwrap();
    let aa_addr = Address([0xAA; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p_aa.code_hash, p_aa.component_bytes.clone());
    b.accounts.insert(aa_addr, Account { code_hash: Some(p_aa.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let admin_aa = derive_tag40(admin, 4314, aa_addr);
    let guardian_aa = derive_tag40(guardian, 4314, aa_addr);
    let session_aa = derive_tag40(session, 4314, aa_addr);
    let new_owner_aa = derive_tag40(new_owner, 4314, aa_addr);

    let mut init_aa = Vec::from(fort_crypto::INIT_SELECTOR);
    init_aa.extend_from_slice(&admin_aa);
    init_aa.extend_from_slice(&guardian_aa);
    init_aa.extend_from_slice(&4314u64.to_le_bytes());
    init_aa.extend_from_slice(&[0x42u8; 32]);
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, admin, 20, init_aa)
        .await
        .expect("init AA");

    let mut grant = Vec::from(fip4_selector("grantSessionKey(tag40,address,u64)"));
    grant.extend_from_slice(&session_aa);
    grant.extend_from_slice(uups_addr.as_bytes());
    grant.extend_from_slice(&10u64.to_le_bytes());
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, admin, 20, grant)
        .await
        .expect("grantSessionKey");

    // V13 security hardening: session keys CANNOT call executeDelegate (owner-only!),
    // they MUST use isolated V13 `executeCall(target, data, nonce)`.
    let mut ex_del_denied = Vec::from(fip4_selector("executeDelegate(address,bytes,u64)"));
    ex_del_denied.extend_from_slice(uups_addr.as_bytes());
    push_bytes(&mut ex_del_denied, &fip4_selector("isFrozen()"));
    ex_del_denied.extend_from_slice(&0u64.to_le_bytes());
    assert!(
        exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, session, 25, ex_del_denied)
            .await
            .is_err()
    );

    let mut ex_ok = Vec::from(fip4_selector("executeCall(address,bytes,uint128,u64)"));
    ex_ok.extend_from_slice(uups_addr.as_bytes());
    push_bytes(&mut ex_ok, &fip4_selector("isFrozen()"));
    ex_ok.extend_from_slice(&0u128.to_le_bytes());
    ex_ok.extend_from_slice(&0u64.to_le_bytes());
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, session, 25, ex_ok.clone())
        .await
        .expect("executeCall");
    // Replay nonce 0 MUST fail
    assert!(
        exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, session, 26, ex_ok)
            .await
            .is_err()
    );
    // Expired at block 31 MUST fail
    let mut ex_late = Vec::from(fip4_selector("executeCall(address,bytes,uint128,u64)"));
    ex_late.extend_from_slice(uups_addr.as_bytes());
    push_bytes(&mut ex_late, &fip4_selector("isFrozen()"));
    ex_late.extend_from_slice(&0u128.to_le_bytes());
    ex_late.extend_from_slice(&1u64.to_le_bytes());
    assert!(
        exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, session, 31, ex_late)
            .await
            .is_err()
    );

    // [AUDIT-H04] Grant a long-lived session key (expires at block 500035), then execute guardian recovery:
    // the pre-recovery session key MUST be invalidated immediately when sessionEpoch increments!
    let mut grant_long = Vec::from(fip4_selector("grantSessionKey(tag40,address,u64)"));
    grant_long.extend_from_slice(&session_aa);
    grant_long.extend_from_slice(uups_addr.as_bytes());
    grant_long.extend_from_slice(&500_000u64.to_le_bytes());
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, admin, 35, grant_long)
        .await
        .expect("grant long-lived session key");

    let mut rec = Vec::from(fip4_selector("proposeRecovery(tag40,u64)"));
    rec.extend_from_slice(&new_owner_aa);
    rec.extend_from_slice(&288_000u64.to_le_bytes());
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, guardian, 40, rec)
        .await
        .expect("proposeRecovery");
    let fin = Vec::from(fip4_selector("finalizeRecovery()"));
    assert!(
        exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, guardian, 288_039, fin.clone())
            .await
            .is_err()
    );
    exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, guardian, 288_040, fin)
        .await
        .expect("finalizeRecovery");
    let own = exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, new_owner, 288_041, Vec::from(fip4_selector("owner()")))
        .await
        .expect("owner");
    assert_eq!(own, new_owner_aa);

    let mut ex_stale = Vec::from(fip4_selector("executeCall(address,bytes,uint128,u64)"));
    ex_stale.extend_from_slice(uups_addr.as_bytes());
    push_bytes(&mut ex_stale, &fip4_selector("isFrozen()"));
    ex_stale.extend_from_slice(&0u128.to_le_bytes());
    ex_stale.extend_from_slice(&1u64.to_le_bytes());
    assert!(
        exec_call(&provider, &vm_v13, aa_addr, p_aa.code_hash, &p_aa.component_bytes, session, 288_042, ex_stale)
            .await
            .is_err(),
        "pre-recovery session key must be revoked after finalizeRecovery()"
    );

    // [AUDIT-M02] Uninitialized local memory array safely reports length == 0 and reverts OOB on read/write
    let arr_src = r#"
        pragma forlica ^0.1.0;
        contract ArrGuard {
            function emptyLen() external view returns (uint64) {
                uint256[] memory a;
                return a.length;
            }
            function readEmpty() external view returns (uint256) {
                uint256[] memory a;
                return a[0];
            }
            function writeEmpty() external returns (bool) {
                uint256[] memory a;
                a[0] = 1;
                return true;
            }
        }
    "#;
    let c_arr = compile_for(arr_src, Some("ArrGuard"), StorageTarget::Slots).unwrap();
    let p_arr = vm.prepare_contract(&c_arr.solid_bytes).unwrap();
    let arr_addr = Address([0x65; 32]);
    let mut b = StateWriteBatch::default();
    b.code.insert(p_arr.code_hash, p_arr.component_bytes.clone());
    b.accounts.insert(arr_addr, Account { code_hash: Some(p_arr.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();
    let len_res = exec_call(&provider, &vm, arr_addr, p_arr.code_hash, &p_arr.component_bytes, admin, 50, Vec::from(fip4_selector("emptyLen()")))
        .await
        .expect("emptyLen");
    assert_eq!(u64::from_le_bytes(len_res.try_into().unwrap()), 0);
    assert!(
        exec_call(&provider, &vm, arr_addr, p_arr.code_hash, &p_arr.component_bytes, admin, 50, Vec::from(fip4_selector("readEmpty()")))
            .await
            .is_err()
    );
    assert!(
        exec_call(&provider, &vm, arr_addr, p_arr.code_hash, &p_arr.component_bytes, admin, 50, Vec::from(fip4_selector("writeEmpty()")))
            .await
            .is_err()
    );
}
