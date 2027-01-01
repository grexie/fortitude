//! Protocol V13 (`v0.8.0`) E2E Tests for:
//! 1. Composable `FRC20 + FRC4626Vault` (real nested `IFRC20(asset).transferFrom/transfer/balanceOf` via V13 `call-contract` / `static-call`)
//! 2. `FIP-4337` `EntryPoint + AAAccount + Counter` (session-key scoping, `try`/`catch` inner revert handling, unauthorized rejection, replay protection)

use forc::{compile_for, StorageTarget};
use fort_crypto::{derive_tag40, fip4_selector, sha3_256, Address, PqKeypair, SigAlg};
use fort_state::{
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot,
    StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

const FRC20_SRC: &str = include_str!("../../../examples/forlica/FRC20.for");
const FRC4626_VAULT_SRC: &str = include_str!("../../../examples/forlica/FRC4626Vault.for");
const AA_ACCOUNT_SRC: &str = include_str!("../../../examples/forlica/AAAccount.for");
const ENTRYPOINT_SRC: &str = include_str!("../../../examples/forlica/EntryPoint.for");

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn decode_u256(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

#[allow(clippy::too_many_arguments)]
async fn vm_call(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller_tag: [u8; 32],
    height: u64,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let ctx = ChainCallContext {
        block_height: height,
        block_timestamp: 1_800_000_000_000 + height * 300,
        tx_hash: [height as u8; 32],
        caller_tag,
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("vm execute");
    if let VmStatus::Success(_) = &res.status {
        if let Some(batch) = res.write_batch.clone() {
            provider.commit_batch(batch).unwrap();
        }
    }
    res
}

#[tokio::test]
async fn v13_nested_frc20_and_frc4626_vault_composition() {
    let c20 = compile_for(FRC20_SRC, Some("FRC20"), StorageTarget::Slots).expect("compile FRC20");
    let c4626 = compile_for(FRC4626_VAULT_SRC, Some("FRC4626Vault"), StorageTarget::Slots)
        .expect("compile FRC4626Vault");
    assert!(c20.component_wasm.len() <= 65_536);
    assert!(c4626.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let p20 = vm.prepare_contract_onchain(&c20.component_wasm).unwrap();
    let p4626 = vm.prepare_contract_onchain(&c4626.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let token_addr = Address([0x20u8; 32]);
    let vault_addr = Address([0x46u8; 32]);
    let alice = [0xA1u8; 32];
    let bob = [0xB2u8; 32];

    let mut seed = StateWriteBatch::default();
    seed.code.insert(p20.code_hash, p20.component_bytes.clone());
    seed.code.insert(p4626.code_hash, p4626.component_bytes.clone());
    seed.accounts.insert(token_addr, Account { code_hash: Some(p20.code_hash), ..Default::default() });
    seed.accounts.insert(vault_addr, Account { code_hash: Some(p4626.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    let alice_tok = derive_tag40(alice, 4314, token_addr);
    let bob_tok = derive_tag40(bob, 4314, token_addr);
    let vault_tok = derive_tag40(vault_addr.0, 4314, token_addr);
    let alice_v = derive_tag40(alice, 4314, vault_addr);

    // 1. Init FRC20 with 10,000 tokens to Alice
    let mut init20 = Vec::from(fort_crypto::INIT_SELECTOR);
    push_str(&mut init20, "Underlying");
    push_str(&mut init20, "UND");
    init20.push(18);
    push_str(&mut init20, "https://fortitude.grexie.com/und.svg");
    init20.extend_from_slice(&u256_le(10_000));
    init20.extend_from_slice(&alice_tok);
    assert!(vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice, 1, init20).await.status.is_success());

    // 2. Init FRC4626Vault pointing at `token_addr`
    let mut init_v = Vec::from(fort_crypto::INIT_SELECTOR);
    push_str(&mut init_v, "Vault UND");
    push_str(&mut init_v, "vUND");
    init_v.push(18);
    push_str(&mut init_v, "https://fortitude.grexie.com/vund.svg");
    init_v.extend_from_slice(token_addr.as_bytes());
    assert!(vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 2, init_v).await.status.is_success());

    // 3. Alice approves vault_addr for 2,000 UND on FRC20
    let mut app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    app.extend_from_slice(&vault_tok);
    app.extend_from_slice(&u256_le(2_000));
    assert_eq!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice, 3, app).await.status,
        VmStatus::Success(vec![1])
    );

    // 4. Alice calls vault.deposit(1_000, alice) -> pulls 1,000 UND from Alice via nested IFRC20(asset).transferFrom!
    let mut dep = Vec::from(fip4_selector("deposit(uint256,tag40)"));
    dep.extend_from_slice(&u256_le(1_000));
    dep.extend_from_slice(&alice_v);
    let r_dep = vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 4, dep).await;
    let shares = match r_dep.status {
        VmStatus::Success(b) => decode_u256(&b),
        other => panic!("vault deposit failed: {other:?}"),
    };
    assert_eq!(shares, 1_000_000, "1000 * (0 + 1000) / (0 + 1) = 1_000_000 shares");

    // Verify live totalAssets() via static-call into FRC20.balanceOf(vault) == 1_000
    let r_ta = vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 5, Vec::from(fip4_selector("totalAssets()"))).await;
    assert_eq!(r_ta.status, VmStatus::Success(u256_le(1_000).to_vec()));

    // 5. Alice donates 500 UND directly to vault (yield accrual!) -> totalAssets == 1_500
    let mut xfer = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    xfer.extend_from_slice(&vault_tok);
    xfer.extend_from_slice(&u256_le(500));
    assert!(vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice, 6, xfer).await.status.is_success());

    // 6. Verify FRC4626Vault.previewDeposit(vault.maxDeposit(alice)) succeeds without uint256 overflow (`FRC-007`)
    let mut md_q = Vec::from(fip4_selector("maxDeposit(tag40)"));
    md_q.extend_from_slice(&alice_v);
    let r_md = vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 8, md_q).await;
    let max_dep = match r_md.status {
        VmStatus::Success(b) => decode_u256(&b),
        other => panic!("maxDeposit failed: {other:?}"),
    };
    assert!(max_dep > 0);
    let mut pd_q = Vec::from(fip4_selector("previewDeposit(uint256)"));
    let mut max_dep_b = [0u8; 32];
    max_dep_b[..16].copy_from_slice(&max_dep.to_le_bytes());
    pd_q.extend_from_slice(&max_dep_b);
    let r_pd = vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 8, pd_q).await;
    assert!(
        r_pd.status.is_success(),
        "previewDeposit(maxDeposit(alice)) MUST succeed without overflow, got {:?}",
        r_pd.status
    );

    // 7. Alice redeems half her shares (500_000) to Bob -> vault pushes ~749 UND to Bob via nested IFRC20(asset).transfer!
    let mut red = Vec::from(fip4_selector("redeem(uint256,bytes40,tag40)"));
    red.extend_from_slice(&u256_le(500_000));
    red.extend_from_slice(&bob_tok);
    red.extend_from_slice(&alice_v);
    let r_red = vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice, 7, red).await;
    let redeemed = match r_red.status {
        VmStatus::Success(b) => decode_u256(&b),
        other => panic!("vault redeem failed: {other:?}"),
    };
    // floor(500_000 * 1_501 / 1_001_000) = 749
    assert_eq!(redeemed, 749);

    let mut b_bal = Vec::from(fip4_selector("balanceOf(tag40)"));
    b_bal.extend_from_slice(&bob_tok);
    let r_bob = vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, bob, 8, b_bal).await;
    assert_eq!(r_bob.status, VmStatus::Success(u256_le(749).to_vec()));
}

/// `Codex FRC-001`: End-to-end verification under Fortitude's real per-contract scoped EOA identity
/// model where `alice_on_token != alice_on_vault` and `bob_on_token != bob_on_vault`:
/// 1. Slippage protection on `FRC20.transferAndCall` -> `FRC4626Vault.onFRC20Received` reverts atomically.
/// 2. Valid `FRC20.transferAndCall` mints shares to `alice_on_vault` (NOT `alice_on_token`).
/// 3. Direct yield donation accrues to existing shareholders; subsequent `bob_on_token` push deposit
///    cannot steal prior yield (`received = min(balAfter - trackedAssets, amount)`).
/// 4. `alice_on_vault` calls `FRC4626Vault.redeem(shares, bob_on_token, alice_on_vault)` delivering
///    spendable underlying tokens directly to `bob_on_token` on `FRC20`.
#[tokio::test]
async fn v13_scoped_eoa_transfer_and_call_frc4626_deposit_yield_slippage_and_redeem() {
    let c20 = compile_for(FRC20_SRC, Some("FRC20"), StorageTarget::Slots).expect("compile FRC20");
    let c4626 = compile_for(FRC4626_VAULT_SRC, Some("FRC4626Vault"), StorageTarget::Slots)
        .expect("compile FRC4626Vault");

    let vm = FortVm::with_v13_defaults().unwrap();
    let p20 = vm.prepare_contract_onchain(&c20.component_wasm).unwrap();
    let p4626 = vm.prepare_contract_onchain(&c4626.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let token_addr = Address([0x21u8; 32]);
    let vault_addr = Address([0x47u8; 32]);

    // Distinct per-contract scoped caller tags for Alice and Bob (FRC-004 / Codex FRC-001)
    let alice_on_token = [0xA1u8; 32];
    let alice_on_vault = [0xA2u8; 32];
    let bob_on_token = [0xB1u8; 32];
    let bob_on_vault = [0xB2u8; 32];
    assert_ne!(alice_on_token, alice_on_vault);
    assert_ne!(bob_on_token, bob_on_vault);

    let mut seed = StateWriteBatch::default();
    seed.code.insert(p20.code_hash, p20.component_bytes.clone());
    seed.code.insert(p4626.code_hash, p4626.component_bytes.clone());
    seed.accounts.insert(token_addr, Account { code_hash: Some(p20.code_hash), ..Default::default() });
    seed.accounts.insert(vault_addr, Account { code_hash: Some(p4626.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    let alice_tok40 = derive_tag40(alice_on_token, 4314, token_addr);
    let alice_v40 = derive_tag40(alice_on_vault, 4314, vault_addr);
    let bob_tok40 = derive_tag40(bob_on_token, 4314, token_addr);
    let bob_v40 = derive_tag40(bob_on_vault, 4314, vault_addr);
    let vault_tok40 = derive_tag40(vault_addr.0, 4314, token_addr);

    // 1. Initialize FRC20 (10_000 UND to alice_on_token) and FRC4626Vault(token_addr)
    let mut init20 = Vec::from(fort_crypto::INIT_SELECTOR);
    push_str(&mut init20, "Underlying");
    push_str(&mut init20, "UND");
    init20.push(18);
    push_str(&mut init20, "https://fortitude.grexie.com/und.svg");
    init20.extend_from_slice(&u256_le(10_000));
    init20.extend_from_slice(&alice_tok40);
    assert!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 1, init20)
            .await
            .status
            .is_success()
    );

    let mut init_v = Vec::from(fort_crypto::INIT_SELECTOR);
    push_str(&mut init_v, "Vault UND");
    push_str(&mut init_v, "vUND");
    init_v.push(18);
    push_str(&mut init_v, "https://fortitude.grexie.com/vund.svg");
    init_v.extend_from_slice(token_addr.as_bytes());
    assert!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 2, init_v)
            .await
            .status
            .is_success()
    );

    // Give Bob 200 UND on token so he can also test push deposit after yield donation
    let mut fund_bob = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    fund_bob.extend_from_slice(&bob_tok40);
    fund_bob.extend_from_slice(&u256_le(200));
    assert!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 3, fund_bob)
            .await
            .status
            .is_success()
    );

    // 1b. Cross-contract anti-misallocation check: passing token-scoped `alice_tok40` in transferAndCall
    //     callback data MUST revert inside FRC4626Vault.onFRC20Received!
    let mut wrong_scope_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    wrong_scope_push.extend_from_slice(vault_addr.as_bytes());
    wrong_scope_push.extend_from_slice(&u256_le(1_000));
    push_bytes(&mut wrong_scope_push, &alice_tok40);
    assert!(
        matches!(
            vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 4, wrong_scope_push)
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "tag40 scoped to token MUST revert when decoded as vault receiver in onFRC20Received"
    );

    // 2. Slippage protection: minSharesOut = 2_000_000 (> expected 1_000_000) MUST revert atomically!
    let mut bad_cb_data = Vec::with_capacity(72);
    bad_cb_data.extend_from_slice(&alice_v40);
    bad_cb_data.extend_from_slice(&u256_le(2_000_000));
    let mut bad_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    bad_push.extend_from_slice(vault_addr.as_bytes());
    bad_push.extend_from_slice(&u256_le(1_000));
    push_bytes(&mut bad_push, &bad_cb_data);
    let r_slip = vm_call(
        &vm,
        &provider,
        token_addr,
        p20.code_hash,
        &p20.component_bytes,
        alice_on_token,
        4,
        bad_push,
    )
    .await;
    assert!(
        matches!(r_slip.status, VmStatus::Reverted(_)),
        "transferAndCall exceeding minSharesOut slippage MUST revert atomically, got {:?}",
        r_slip.status
    );
    // Verify zero state change on slippage revert (alice_on_token still has 9_800 UND, vault has 0)
    let mut bal_q = Vec::from(fip4_selector("balanceOf(tag40)"));
    bal_q.extend_from_slice(&alice_tok40);
    assert_eq!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 5, bal_q)
            .await
            .status,
        VmStatus::Success(u256_le(9_800).to_vec())
    );
    assert_eq!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 5, Vec::from(fip4_selector("totalAssets()")))
            .await
            .status,
        VmStatus::Success(u256_le(0).to_vec())
    );

    // 3. Valid single-tx push deposit: alice_on_token pushes 1_000 UND -> shares credited to alice_on_vault!
    let mut ok_cb_data = Vec::with_capacity(72);
    ok_cb_data.extend_from_slice(&alice_v40);
    ok_cb_data.extend_from_slice(&u256_le(1_000_000));
    let mut ok_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    ok_push.extend_from_slice(vault_addr.as_bytes());
    ok_push.extend_from_slice(&u256_le(1_000));
    push_bytes(&mut ok_push, &ok_cb_data);
    assert_eq!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 6, ok_push)
            .await
            .status,
        VmStatus::Success(vec![1])
    );

    // Verify shares live strictly under `alice_on_vault` (1_000_000), NOT `alice_on_token` (0)!
    let mut vbal_a_vault = Vec::from(fip4_selector("balanceOf(tag40)"));
    vbal_a_vault.extend_from_slice(&alice_v40);
    assert_eq!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 7, vbal_a_vault)
            .await
            .status,
        VmStatus::Success(u256_le(1_000_000).to_vec())
    );
    let mut vbal_a_tok = Vec::from(fip4_selector("balanceOf(tag40)"));
    vbal_a_tok.extend_from_slice(&derive_tag40(alice_on_token, 4314, vault_addr));
    assert_eq!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 7, vbal_a_tok)
            .await
            .status,
        VmStatus::Success(u256_le(0).to_vec())
    );

    // 4. Yield donation: alice_on_token transfers 500 UND directly into vault -> totalAssets == 1_500
    let mut donate = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    donate.extend_from_slice(&vault_tok40);
    donate.extend_from_slice(&u256_le(500));
    assert!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, alice_on_token, 8, donate)
            .await
            .status
            .is_success()
    );
    assert_eq!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 9, Vec::from(fip4_selector("totalAssets()")))
            .await
            .status,
        VmStatus::Success(u256_le(1_500).to_vec())
    );

    // 5. Bob pushes 100 UND via transferAndCall (40-byte receiver-only callback data) AFTER yield donation:
    //    Vault MUST price Bob against balBefore = 1_500 (NOT steal the 500 yield donation)!
    //    Expected shares = floor(100 * (1_000_000 + 1000) / (1_500 + 1)) = 66_688.
    let mut bob_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    bob_push.extend_from_slice(vault_addr.as_bytes());
    bob_push.extend_from_slice(&u256_le(100));
    push_bytes(&mut bob_push, &bob_v40);
    assert_eq!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, bob_on_token, 10, bob_push)
            .await
            .status,
        VmStatus::Success(vec![1])
    );
    let mut vbal_b = Vec::from(fip4_selector("balanceOf(tag40)"));
    vbal_b.extend_from_slice(&bob_v40);
    assert_eq!(
        vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, bob_on_vault, 11, vbal_b)
            .await
            .status,
        VmStatus::Success(u256_le(66_688).to_vec()),
        "subsequent push deposit must NOT steal prior yield donation"
    );

    // 5b. Passing vault-scoped `bob_v40` as `receiver` into `redeem` MUST revert inside `IFRC20(asset).transfer`!
    let mut bad_red = Vec::from(fip4_selector("redeem(uint256,bytes40,tag40)"));
    bad_red.extend_from_slice(&u256_le(500_000));
    bad_red.extend_from_slice(&bob_v40);
    bad_red.extend_from_slice(&alice_v40);
    assert!(
        matches!(
            vm_call(&vm, &provider, vault_addr, p4626.code_hash, &p4626.component_bytes, alice_on_vault, 12, bad_red)
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "redeem with vault-scoped receiver tag40 MUST revert in FRC20 before stranding funds"
    );

    // 6. Cross-scope redeem: alice_on_vault redeems 500_000 shares, explicitly specifying
    //    `receiver = bob_tok40` (token-scoped!) and `owner = alice_v40` (vault-scoped!).
    //    Expected redeemed = floor(500_000 * (1_600 + 1) / (1_066_688 + 1000)) = 749 UND.
    let mut red = Vec::from(fip4_selector("redeem(uint256,bytes40,tag40)"));
    red.extend_from_slice(&u256_le(500_000));
    red.extend_from_slice(&bob_tok40);
    red.extend_from_slice(&alice_v40);
    let r_red = vm_call(
        &vm,
        &provider,
        vault_addr,
        p4626.code_hash,
        &p4626.component_bytes,
        alice_on_vault,
        12,
        red,
    )
    .await;
    let redeemed = match r_red.status {
        VmStatus::Success(b) => decode_u256(&b),
        other => panic!("scoped vault redeem failed: {other:?}"),
    };
    assert_eq!(redeemed, 749, "Alice's half-share redemption must include pro-rata yield");

    // Verify Bob received 749 UND on `bob_on_token` (100 remaining + 749 = 849) and can immediately spend it!
    let mut spend_bob = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    spend_bob.extend_from_slice(&alice_tok40);
    spend_bob.extend_from_slice(&u256_le(849));
    assert_eq!(
        vm_call(&vm, &provider, token_addr, p20.code_hash, &p20.component_bytes, bob_on_token, 13, spend_bob)
            .await
            .status,
        VmStatus::Success(vec![1]),
        "bob_on_token MUST be able to spend redeemed underlying tokens on FRC20"
    );
}

#[tokio::test]
async fn v13_fip4337_entrypoint_aa_account_session_keys_and_try_catch() {
    let target_src = r#"
pragma forlica ^0.8.0;
contract TargetApp {
    uint256 public total;
    tag40 public lastCaller;

    function add(uint256 x) external returns (uint256) {
        require(x > 0, "Target: zero x");
        total += x;
        lastCaller = msg.sender;
        return total;
    }
}
"#;
    let c_ep = compile_for(ENTRYPOINT_SRC, Some("EntryPoint"), StorageTarget::Slots).expect("compile EntryPoint");
    let c_aa = compile_for(AA_ACCOUNT_SRC, Some("AAAccount"), StorageTarget::Slots).expect("compile AAAccount");
    let c_tgt = compile_for(target_src, Some("TargetApp"), StorageTarget::Slots).expect("compile TargetApp");
    assert!(c_ep.component_wasm.len() <= 65_536);
    assert!(c_aa.component_wasm.len() <= 65_536);

    let vm = FortVm::with_v13_defaults().unwrap();
    let p_ep = vm.prepare_contract_onchain(&c_ep.component_wasm).unwrap();
    let p_aa = vm.prepare_contract_onchain(&c_aa.component_wasm).unwrap();
    let p_tgt = vm.prepare_contract_onchain(&c_tgt.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let ep_addr = Address([0xE1u8; 32]);
    let aa_addr = Address([0xAAu8; 32]);
    let tgt_addr = Address([0x77u8; 32]);
    let owner = [0x01u8; 32];
    let guardian = [0x02u8; 32];
    let session_key = [0x03u8; 32];
    let attacker = [0x09u8; 32];
    let bundler = [0x0Bu8; 32];

    let mut seed = StateWriteBatch::default();
    seed.code.insert(p_ep.code_hash, p_ep.component_bytes.clone());
    seed.code.insert(p_aa.code_hash, p_aa.component_bytes.clone());
    seed.code.insert(p_tgt.code_hash, p_tgt.component_bytes.clone());
    seed.accounts.insert(ep_addr, Account { code_hash: Some(p_ep.code_hash), ..Default::default() });
    seed.accounts.insert(aa_addr, Account { code_hash: Some(p_aa.code_hash), ..Default::default() });
    seed.accounts.insert(tgt_addr, Account { code_hash: Some(p_tgt.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    // 1. Init AAAccount(owner, guardian, chainId, genesisHash), setEntryPoint(ep_addr), grantSessionKey(session_key, tgt_addr, 50)
    let mut init_aa = Vec::from(fort_crypto::INIT_SELECTOR);
    init_aa.extend_from_slice(&derive_tag40(owner, 4314, aa_addr));
    init_aa.extend_from_slice(&derive_tag40(guardian, 4314, aa_addr));
    init_aa.extend_from_slice(&4314u64.to_le_bytes());
    init_aa.extend_from_slice(&[0x42u8; 32]);
    assert!(vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 1, init_aa).await.status.is_success());

    let mut set_ep = Vec::from(fip4_selector("setEntryPoint(address)"));
    set_ep.extend_from_slice(ep_addr.as_bytes());
    assert!(vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 2, set_ep).await.status.is_success());

    let mut grant = Vec::from(fip4_selector("grantSessionKey(tag40,address,u64)"));
    grant.extend_from_slice(&derive_tag40(session_key, 4314, aa_addr));
    grant.extend_from_slice(tgt_addr.as_bytes());
    grant.extend_from_slice(&50u64.to_le_bytes());
    assert!(vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 3, grant).await.status.is_success());

    // 2. Spoofed bundler attempting to pass `session_key` without being `session_key` MUST revert (`[CONTRACT-C01]`)!
    let mut inner_add = Vec::from(fip4_selector("add(uint256)"));
    inner_add.extend_from_slice(&u256_le(25));
    let mut hop = Vec::from(fip4_selector("handleOp(address,address,address,u64,uint128,bytes)"));
    hop.extend_from_slice(aa_addr.as_bytes());
    hop.extend_from_slice(&session_key);
    hop.extend_from_slice(tgt_addr.as_bytes());
    hop.extend_from_slice(&0u64.to_le_bytes());
    hop.extend_from_slice(&0u128.to_le_bytes());
    push_bytes(&mut hop, &inner_add);

    assert!(
        matches!(
            vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, bundler, 10, hop.clone()).await.status,
            VmStatus::Reverted(_)
        ),
        "unauthenticated bundler spoofing session_key must be rejected"
    );

    // 2b. Authenticated `session_key` calls EntryPoint.handleOp(aa_addr, session_key, tgt_addr, nonce=0, value=0, add(25)) -> succeeds!
    let r_op1 = vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, session_key, 10, hop.clone()).await;
    assert_eq!(r_op1.status, VmStatus::Success(vec![1]), "session-key UserOp via EntryPoint must succeed");

    // Verify TargetApp.total == 25 and TargetApp.lastCaller == derive_tag40(aa_addr, 4314, tgt_addr)!
    let r_tot = vm_call(&vm, &provider, tgt_addr, p_tgt.code_hash, &p_tgt.component_bytes, bundler, 11, Vec::from(fip4_selector("total()"))).await;
    assert_eq!(r_tot.status, VmStatus::Success(u256_le(25).to_vec()));
    let r_lc = vm_call(&vm, &provider, tgt_addr, p_tgt.code_hash, &p_tgt.component_bytes, bundler, 11, Vec::from(fip4_selector("lastCaller()"))).await;
    assert_eq!(r_lc.status, VmStatus::Success(derive_tag40(aa_addr.0, 4314, tgt_addr).to_vec()));

    // 3. Replaying nonce=0 MUST fail validation!
    let r_replay = vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, session_key, 12, hop).await;
    assert!(matches!(r_replay.status, VmStatus::Reverted(_)), "replayed UserOp nonce must revert");

    // 4. Unauthorized attacker signer MUST fail validation!
    let mut hop_att = Vec::from(fip4_selector("handleOp(address,address,address,u64,uint128,bytes)"));
    hop_att.extend_from_slice(aa_addr.as_bytes());
    hop_att.extend_from_slice(&attacker);
    hop_att.extend_from_slice(tgt_addr.as_bytes());
    hop_att.extend_from_slice(&1u64.to_le_bytes());
    hop_att.extend_from_slice(&0u128.to_le_bytes());
    push_bytes(&mut hop_att, &inner_add);
    assert!(matches!(
        vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, attacker, 13, hop_att).await.status,
        VmStatus::Reverted(_)
    ));

    // 5. Inner TargetApp revert (`add(0)`) is caught cleanly by EntryPoint's `try`/`catch`!
    //    EntryPoint returns `false` (`Ok([0])`) without aborting the bundle, AND nonce=1 is
    //    permanently consumed (`[CONTRACT-H01]`) so replaying the reverting UserOp fails!
    let mut inner_zero = Vec::from(fip4_selector("add(uint256)"));
    inner_zero.extend_from_slice(&u256_le(0));
    let mut hop_rev = Vec::from(fip4_selector("handleOp(address,address,address,u64,uint128,bytes)"));
    hop_rev.extend_from_slice(aa_addr.as_bytes());
    hop_rev.extend_from_slice(&session_key);
    hop_rev.extend_from_slice(tgt_addr.as_bytes());
    hop_rev.extend_from_slice(&1u64.to_le_bytes());
    hop_rev.extend_from_slice(&0u128.to_le_bytes());
    push_bytes(&mut hop_rev, &inner_zero);
    let r_rev = vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, session_key, 14, hop_rev.clone()).await;
    assert_eq!(r_rev.status, VmStatus::Success(vec![0]), "EntryPoint must catch inner Target revert cleanly");
    assert!(
        matches!(
            vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, session_key, 15, hop_rev).await.status,
            VmStatus::Reverted(_)
        ),
        "reverting UserOp nonce must stay consumed and reject replay"
    );
}

/// `TEST-001`: End-to-end verification of `EntryPoint.handleSignedOp` + `AAAccount.validateSignedUserOp`
/// + `ownerPkHash` with real post-quantum ML-DSA-65 signatures:
/// 1. Valid ML-DSA-65 signed UserOp submitted by an unprivileged bundler succeeds and forwards the exact `callValue`.
/// 2. Bundler tampering `callValue` (raising value above signed amount) REVERTS atomically.
/// 3. Replaying an already-consumed nonce REVERTS.
/// 4. Guardian recovery clears `ownerPkHash` (and `entryPoint`), so old owner ML-DSA-65 signatures REVERT.
#[tokio::test]
async fn test001_fip4337_handle_signed_op_mldsa65_callvalue_binding_replay_and_recovery() {
    let target_src = r#"
pragma forlica ^0.8.0;
contract ValueTarget {
    uint128 public totalReceived;
    uint256 public totalAdded;
    tag40 public lastCaller;

    function depositAndAdd(uint256 x) external payable returns (uint256) {
        uint128 v = custody.accept();
        totalReceived += v;
        totalAdded += x;
        lastCaller = msg.sender;
        return totalAdded;
    }
}
"#;
    let c_ep = compile_for(ENTRYPOINT_SRC, Some("EntryPoint"), StorageTarget::Slots)
        .expect("compile EntryPoint");
    let c_aa = compile_for(AA_ACCOUNT_SRC, Some("AAAccount"), StorageTarget::Slots)
        .expect("compile AAAccount");
    let c_tgt = compile_for(target_src, Some("ValueTarget"), StorageTarget::Slots)
        .expect("compile ValueTarget");

    let vm = FortVm::with_v13_defaults().unwrap();
    let p_ep = vm.prepare_contract_onchain(&c_ep.component_wasm).unwrap();
    let p_aa = vm.prepare_contract_onchain(&c_aa.component_wasm).unwrap();
    let p_tgt = vm.prepare_contract_onchain(&c_tgt.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let ep_addr = Address([0xE2u8; 32]);
    let aa_addr = Address([0xABu8; 32]);
    let tgt_addr = Address([0x78u8; 32]);
    let chain_id: u64 = 4314;
    let genesis_hash: [u8; 32] = [0x42u8; 32];
    let owner = [0x01u8; 32];
    let new_owner = [0x05u8; 32];
    let guardian = [0x02u8; 32];
    let bundler = [0x0Bu8; 32];

    let initial_aa_custody: u128 = 5_000;
    let mut seed = StateWriteBatch::default();
    seed.code.insert(p_ep.code_hash, p_ep.component_bytes.clone());
    seed.code.insert(p_aa.code_hash, p_aa.component_bytes.clone());
    seed.code.insert(p_tgt.code_hash, p_tgt.component_bytes.clone());
    seed.accounts.insert(ep_addr, Account { code_hash: Some(p_ep.code_hash), ..Default::default() });
    seed.accounts.insert(
        aa_addr,
        Account {
            balance: initial_aa_custody,
            code_hash: Some(p_aa.code_hash),
            ..Default::default()
        },
    );
    seed.custody_updates.insert(
        aa_addr,
        ContractCustodyState {
            custody_balance: initial_aa_custody,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    seed.accounts.insert(tgt_addr, Account { code_hash: Some(p_tgt.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    // Helper that signs the exact FIP-4337 v2 UserOp digest checked by AAAccount.validateSignedUserOp
    let sign_user_op = |kp: &PqKeypair,
                        target: Address,
                        call_value: u128,
                        call_data: &[u8],
                        op_nonce: u64,
                        deadline: u64|
     -> Vec<u8> {
        let call_digest = sha3_256(call_data);
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(b"fort:fip4337:userop:v2");
        pre.extend_from_slice(&chain_id.to_le_bytes());
        pre.extend_from_slice(&genesis_hash);
        pre.extend_from_slice(ep_addr.as_bytes());
        pre.extend_from_slice(aa_addr.as_bytes());
        pre.extend_from_slice(target.as_bytes());
        pre.extend_from_slice(&call_value.to_le_bytes());
        pre.extend_from_slice(&call_digest);
        pre.extend_from_slice(&op_nonce.to_le_bytes());
        pre.extend_from_slice(&deadline.to_le_bytes());
        let op_hash = sha3_256(&pre);
        kp.sign(&op_hash).expect("ML-DSA-65 sign userop")
    };

    let build_handle_signed_op = |pk: &[u8],
                                  sig: &[u8],
                                  target: Address,
                                  op_nonce: u64,
                                  deadline: u64,
                                  call_value: u128,
                                  call_data: &[u8]|
     -> Vec<u8> {
        let mut pl = Vec::from(fip4_selector(
            "handleSignedOp(address,bytes,bytes,address,u64,u64,uint128,bytes)",
        ));
        pl.extend_from_slice(aa_addr.as_bytes());
        push_bytes(&mut pl, pk);
        push_bytes(&mut pl, sig);
        pl.extend_from_slice(target.as_bytes());
        pl.extend_from_slice(&op_nonce.to_le_bytes());
        pl.extend_from_slice(&deadline.to_le_bytes());
        pl.extend_from_slice(&call_value.to_le_bytes());
        push_bytes(&mut pl, call_data);
        pl
    };

    // 1. Initialize AAAccount, set EntryPoint, and register ML-DSA-65 ownerPkHash
    let owner_kp = PqKeypair::generate(SigAlg::MlDsa65).expect("generate owner ML-DSA-65 keypair");
    let owner_pk_hash = sha3_256(&owner_kp.pubkey);

    let mut init_aa = Vec::from(fort_crypto::INIT_SELECTOR);
    init_aa.extend_from_slice(&derive_tag40(owner, chain_id, aa_addr));
    init_aa.extend_from_slice(&derive_tag40(guardian, chain_id, aa_addr));
    init_aa.extend_from_slice(&chain_id.to_le_bytes());
    init_aa.extend_from_slice(&genesis_hash);
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 1, init_aa)
            .await
            .status
            .is_success()
    );

    let mut set_ep = Vec::from(fip4_selector("setEntryPoint(address)"));
    set_ep.extend_from_slice(ep_addr.as_bytes());
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 2, set_ep.clone())
            .await
            .status
            .is_success()
    );

    let mut set_pk = Vec::from(fip4_selector("setOwnerPkHash(bytes32)"));
    set_pk.extend_from_slice(&owner_pk_hash);
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, owner, 3, set_pk)
            .await
            .status
            .is_success()
    );

    // 2. Valid signed op (nonce=0, callValue=250, deadline=100) submitted by unprivileged `bundler`!
    let mut inner_call = Vec::from(fip4_selector("depositAndAdd(uint256)"));
    inner_call.extend_from_slice(&u256_le(42));
    let sig0 = sign_user_op(&owner_kp, tgt_addr, 250, &inner_call, 0, 100);
    let op0 = build_handle_signed_op(&owner_kp.pubkey, &sig0, tgt_addr, 0, 100, 250, &inner_call);
    let r_ok = vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, bundler, 10, op0.clone()).await;
    assert_eq!(
        r_ok.status,
        VmStatus::Success(vec![1]),
        "valid ML-DSA-65 handleSignedOp must succeed: {:?}",
        r_ok.status
    );

    // Verify ValueTarget received exact callValue=250, totalAdded=42, and lastCaller=aa_addr!
    assert_eq!(
        vm_call(&vm, &provider, tgt_addr, p_tgt.code_hash, &p_tgt.component_bytes, bundler, 11, Vec::from(fip4_selector("totalReceived()")))
            .await
            .status,
        VmStatus::Success(250u128.to_le_bytes().to_vec()),
        "TargetApp must receive exact forwarded callValue"
    );
    assert_eq!(
        vm_call(&vm, &provider, tgt_addr, p_tgt.code_hash, &p_tgt.component_bytes, bundler, 11, Vec::from(fip4_selector("totalAdded()")))
            .await
            .status,
        VmStatus::Success(u256_le(42).to_vec())
    );
    assert_eq!(
        vm_call(&vm, &provider, tgt_addr, p_tgt.code_hash, &p_tgt.component_bytes, bundler, 11, Vec::from(fip4_selector("lastCaller()")))
            .await
            .status,
        VmStatus::Success(derive_tag40(aa_addr.0, chain_id, tgt_addr).to_vec())
    );

    // 3. Bundler tampers `callValue`: owner signs callValue=100 for nonce=1, bundler submits callValue=500 -> MUST REVERT!
    let sig1_100 = sign_user_op(&owner_kp, tgt_addr, 100, &inner_call, 1, 100);
    let op1_tampered =
        build_handle_signed_op(&owner_kp.pubkey, &sig1_100, tgt_addr, 1, 100, 500, &inner_call);
    assert!(
        matches!(
            vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, bundler, 12, op1_tampered)
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "TEST-001: bundler raising callValue above signed amount MUST revert"
    );

    // 4. Replaying nonce=0 with original valid signature MUST REVERT!
    assert!(
        matches!(
            vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, bundler, 13, op0)
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "TEST-001: replaying consumed nonce=0 MUST revert"
    );

    // 5. Guardian recovery clears `ownerPkHash` (and `entryPoint`), so old owner's freshly signed op REVERTS!
    let mut prop_rec = Vec::from(fip4_selector("proposeRecovery(tag40,u64)"));
    prop_rec.extend_from_slice(&derive_tag40(new_owner, chain_id, aa_addr));
    prop_rec.extend_from_slice(&288_000u64.to_le_bytes());
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, guardian, 20, prop_rec)
            .await
            .status
            .is_success()
    );
    let fin_rec = Vec::from(fip4_selector("finalizeRecovery()"));
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, guardian, 20 + 288_000, fin_rec)
            .await
            .status
            .is_success()
    );
    // Verify ownerPkHash is cleared to bytes32(0) on-chain!
    assert_eq!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, bundler, 20 + 288_001, Vec::from(fip4_selector("ownerPkHash()")))
            .await
            .status,
        VmStatus::Success([0u8; 32].to_vec()),
        "guardian recovery MUST zero ownerPkHash"
    );
    // Even after new_owner re-attaches EntryPoint, old owner's valid ML-DSA-65 signature for nonce=1 MUST REVERT!
    assert!(
        vm_call(&vm, &provider, aa_addr, p_aa.code_hash, &p_aa.component_bytes, new_owner, 20 + 288_002, set_ep)
            .await
            .status
            .is_success()
    );
    let h_post = 20 + 288_010;
    let sig_old_post = sign_user_op(&owner_kp, tgt_addr, 100, &inner_call, 1, h_post + 100);
    let op_old_post = build_handle_signed_op(
        &owner_kp.pubkey,
        &sig_old_post,
        tgt_addr,
        1,
        h_post + 100,
        100,
        &inner_call,
    );
    assert!(
        matches!(
            vm_call(&vm, &provider, ep_addr, p_ep.code_hash, &p_ep.component_bytes, bundler, h_post, op_old_post)
                .await
                .status,
            VmStatus::Reverted(_)
        ),
        "TEST-001: old owner ML-DSA-65 signature MUST revert after guardian recovery clears ownerPkHash"
    );
}

#[tokio::test]
async fn frc007_frc4634_shielded_deposit_yield_rounding_succeeds_cleanly() {
    use forc::circuit::{PrivateBinding, PublicBinding};
    use fort_crypto::{
        compile_l2_program, hash_bytes_to_koala_bytes32, koala_digest_to_bytes32,
        koala_merkle_hash_bytes32_strict, Fip114L2Witness, DOM_FRC34_OWNER,
        DOM_FRC4634_DEPOSIT_NF, DOM_FRC4634_SHARE, DOM_FRC4634_YIELD_NF, DOM_SPEND_PK,
    };
    use fort_zk::koala::{
        bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, p2_sponge, u128_to_limbs5,
        KoalaDigest,
    };
    use std::collections::HashMap;

    let frc4634_src = include_str!("../../../examples/forlica/FRC4634.for");
    let out = compile_for(frc4634_src, Some("FRC4634"), StorageTarget::Slots).unwrap();
    let vm = FortVm::with_v9_defaults().unwrap();
    let prep = vm.prepare_contract(&out.solid_bytes).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let addr = Address([0x47u8; 32]);
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(addr, Account { code_hash: Some(prep.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    let chain_id: u64 = 4314;
    let genesis_hash: [u8; 32] = [0x42u8; 32];
    let a = hash_bytes_to_koala_bytes32(addr.as_bytes());
    let c = hash_bytes_to_koala_bytes32(&chain_id.to_le_bytes());
    let g = hash_bytes_to_koala_bytes32(&genesis_hash);
    let base_dom = koala_merkle_hash_bytes32_strict(&a, &c).unwrap();
    let ds_b = koala_merkle_hash_bytes32_strict(&base_dom, &g).unwrap();
    let ds_d = bytes32_to_koala_strict(&ds_b).unwrap();

    let d_hash = |t: &[u8]| bytes32_to_koala_hashed(&sha3_256(t));
    let d_bytes = |d: &KoalaDigest| koala_digest_to_bytes32(d);
    let zero_d: KoalaDigest = [p3_field::PrimeCharacteristicRing::ZERO; 8];

    let steward_sk = d_hash(b"frc007-steward-sk");
    let steward_pk = p2_sponge(DOM_SPEND_PK, &[steward_sk]);
    let alice_sk = d_hash(b"frc007-alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let mut init = Vec::from(fip4_selector("init(string,string,u8,string,bytes32,bytes32,u64,bytes32)"));
    push_str(&mut init, "Shielded Yield Vault");
    push_str(&mut init, "svFORT");
    init.push(6);
    push_str(&mut init, "https://v");
    init.extend_from_slice(&[0x11u8; 32]);
    init.extend_from_slice(&d_bytes(&steward_pk));
    init.extend_from_slice(&chain_id.to_le_bytes());
    init.extend_from_slice(&genesis_hash);
    assert!(vm_call(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, [0x01; 32], 1, init).await.status.is_success());

    let prove_dep = |assets: u128, shares_out: u128, min_shares: u128, nonce_tag: &[u8], seed_byte: u8| {
        let dep_nonce = d_hash(nonce_tag);
        let nf = p2_sponge(DOM_FRC4634_DEPOSIT_NF, &[ds_d, steward_sk, limbs5_pad8(u128_to_limbs5(assets)), dep_nonce]);
        let sa = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(nonce_tag)]);
        let ba = d_hash(&[nonce_tag, b"-b0"].concat());
        let bd = d_hash(&[nonce_tag, b"-b1"].concat());
        let cm0 = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, sa, limbs5_pad8(u128_to_limbs5(shares_out)), ba]);
        let cm1 = p2_sponge(DOM_FRC4634_SHARE, &[ds_d, zero_d, zero_d, limbs5_pad8(u128_to_limbs5(0)), bd]);
        let enc = b"frc007-dep".to_vec();
        let aux = hash_bytes_to_koala_bytes32(&enc);

        let circ = out.circuits.iter().find(|x| x.function_name == "shieldedDeposit").unwrap();
        let priv_d = HashMap::from([
            ("stewardSk", steward_sk),
            ("depositNonce", dep_nonce),
            ("outMap0", zero_d),
            ("outStealth0", sa),
            ("outBlind0", ba),
            ("outMap1", zero_d),
            ("outStealth1", zero_d),
            ("outBlind1", bd),
        ]);
        let priv_u = HashMap::from([("valOut0", shares_out), ("valOut1", 0u128)]);
        let pub_d = HashMap::from([
            ("domainSep", ds_b),
            ("stewardComm", d_bytes(&steward_pk)),
            ("depositNf", d_bytes(&nf)),
            ("shareCm0", d_bytes(&cm0)),
            ("shareCm1", d_bytes(&cm1)),
            ("auxHash", aux),
        ]);
        let pub_u = HashMap::from([("assets", assets), ("sharesOut", shares_out), ("minSharesOut", min_shares)]);
        let mut w = Fip114L2Witness::default();
        w.digests = vec![zero_d; 16];
        for pb in &circ.private_bindings {
            match pb {
                PrivateBinding::InitReg { name, reg_idx } => w.init_regs[*reg_idx as usize] = priv_d[name.as_str()],
                PrivateBinding::WitnessDigest { name, witness_idx } => w.digests[*witness_idx as usize] = priv_d[name.as_str()],
                PrivateBinding::Uint128Val { name, val_idx } => {
                    w.values[*val_idx as usize] = if let Some(pn) = name.strip_prefix("__pub_") {
                        pub_u[pn]
                    } else {
                        priv_u[name.as_str()]
                    };
                }
                _ => {}
            }
        }
        let mut pub_blocks = Vec::with_capacity(circ.public_bindings.len());
        for b in &circ.public_bindings {
            let dig = match b {
                PublicBinding::ContractAddress => bytes32_to_koala_hashed(addr.as_bytes()),
                PublicBinding::CanonicalDigest { param_name } => bytes32_to_koala_strict(&pub_d[param_name.as_str()]).unwrap(),
                PublicBinding::HashedBytes32 { param_name } => bytes32_to_koala_hashed(&pub_d[param_name.as_str()]),
                PublicBinding::HashedDynamic { param_name } => bytes32_to_koala_strict(&pub_d[param_name.as_str()]).unwrap(),
                PublicBinding::Uint128Limbs { param_name } => limbs5_pad8(u128_to_limbs5(pub_u[param_name.as_str()])),
                PublicBinding::ScalarU64Limbs { .. } => unreachable!(),
            };
            pub_blocks.push(dig);
        }
        let compiled = compile_l2_program(&circ.program).unwrap();
        let pf = compiled
            .prove_v2_for_protocol(&w, &pub_blocks, chain_id, addr.as_bytes(), [seed_byte; 32], vm.protocol_version())
            .unwrap();

        let mut pl = Vec::from(fip4_selector("shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&d_bytes(&steward_pk));
        pl.extend_from_slice(&d_bytes(&nf));
        pl.extend_from_slice(&assets.to_le_bytes());
        pl.extend_from_slice(&shares_out.to_le_bytes());
        pl.extend_from_slice(&min_shares.to_le_bytes());
        pl.extend_from_slice(&d_bytes(&cm0));
        pl.extend_from_slice(&d_bytes(&cm1));
        pl.extend_from_slice(&aux);
        push_bytes(&mut pl, &enc);
        pl.extend_from_slice(&(pf.len() as u32).to_le_bytes());
        pl.extend_from_slice(&pf);
        pl
    };

    // 1. Initial deposit: 10_000 assets -> 10_000_000 shares
    assert!(vm_call(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, [0x02; 32], 2, prove_dep(10_000, 10_000_000, 10_000_000, b"d1", 0x11)).await.status.is_success());

    // 2. Accrue 3_000 yield -> totalAssets = 13_000, totalShares = 10_000_000
    let y_nonce = d_hash(b"y1");
    let y_nf = p2_sponge(DOM_FRC4634_YIELD_NF, &[ds_d, steward_sk, limbs5_pad8(u128_to_limbs5(3_000)), y_nonce]);
    let aux_y = hash_bytes_to_koala_bytes32(b"y1");
    let c_y = out.circuits.iter().find(|x| x.function_name == "shieldedAccrueYield").unwrap();
    let mut w_y = Fip114L2Witness::default();
    w_y.digests = vec![zero_d; 4];
    for pb in &c_y.private_bindings {
        match pb {
            PrivateBinding::InitReg { name, reg_idx } => {
                w_y.init_regs[*reg_idx as usize] = if name == "stewardSk" { steward_sk } else { y_nonce };
            }
            PrivateBinding::WitnessDigest { name, witness_idx } => {
                w_y.digests[*witness_idx as usize] = if name == "stewardSk" { steward_sk } else { y_nonce };
            }
            PrivateBinding::Uint128Val { val_idx, .. } => w_y.values[*val_idx as usize] = 3_000,
            _ => {}
        }
    }
    let pub_y_d = HashMap::from([
        ("domainSep", ds_b),
        ("stewardComm", d_bytes(&steward_pk)),
        ("yieldNf", d_bytes(&y_nf)),
        ("auxHash", aux_y),
    ]);
    let pub_y: Vec<KoalaDigest> = c_y
        .public_bindings
        .iter()
        .map(|b| match b {
            PublicBinding::ContractAddress => bytes32_to_koala_hashed(addr.as_bytes()),
            PublicBinding::CanonicalDigest { param_name } => bytes32_to_koala_strict(&pub_y_d[param_name.as_str()]).unwrap(),
            PublicBinding::HashedBytes32 { param_name } => bytes32_to_koala_hashed(&pub_y_d[param_name.as_str()]),
            PublicBinding::HashedDynamic { param_name } => bytes32_to_koala_strict(&pub_y_d[param_name.as_str()]).unwrap(),
            PublicBinding::Uint128Limbs { .. } => limbs5_pad8(u128_to_limbs5(3_000)),
            PublicBinding::ScalarU64Limbs { .. } => unreachable!(),
        })
        .collect();
    let pf_y = compile_l2_program(&c_y.program)
        .unwrap()
        .prove_v2_for_protocol(&w_y, &pub_y, chain_id, addr.as_bytes(), [0x12; 32], vm.protocol_version())
        .unwrap();
    let mut pl_y = Vec::from(fip4_selector("shieldedAccrueYield(bytes32,bytes32,bytes32,uint128,bytes32,bytes)"));
    pl_y.extend_from_slice(&ds_b);
    pl_y.extend_from_slice(&d_bytes(&steward_pk));
    pl_y.extend_from_slice(&d_bytes(&y_nf));
    pl_y.extend_from_slice(&3_000u128.to_le_bytes());
    pl_y.extend_from_slice(&aux_y);
    pl_y.extend_from_slice(&(pf_y.len() as u32).to_le_bytes());
    pl_y.extend_from_slice(&pf_y);
    assert!(vm_call(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, [0x03; 32], 3, pl_y).await.status.is_success());

    // 3. Yield-rounding deposit: assets=1_001, sharesOut=769_248 -> ceil(769_248 * 13_001 / 10_001_000) = 1_000 actualAssets
    //    Verifies `FRC4634.shieldedDeposit` succeeds cleanly and credits exact rounded `actualAssets = 1_000` (totalAssets = 14_000)!
    let r_dep2 = vm_call(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, [0x04; 32], 4, prove_dep(1_001, 769_248, 769_000, b"d2", 0x13)).await;
    assert_eq!(r_dep2.status, VmStatus::Success(769_248u128.to_le_bytes().to_vec()));
    let r_ta = vm_call(&vm, &provider, addr, prep.code_hash, &prep.component_bytes, [0x04; 32], 4, Vec::from(fip4_selector("totalAssets()"))).await;
    assert_eq!(r_ta.status, VmStatus::Success(14_000u128.to_le_bytes().to_vec()));
}
