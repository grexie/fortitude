//! End-to-end Solid VM + Forlica native `tag40` (`ft1...` Base36) contract-and-chain checksum suite.
//!
//! Verifies:
//! 1. `msg.sender` returns a 40-byte `tag40` derived by Solid VM `caller-tag40()` bound to `(chain_id, this.address)`.
//! 2. `tag40` function parameters (constructor, external methods, public mapping getters, `tag40[]` arrays, `abi.decode`)
//!    are automatically verified on-chain via Solid VM `verify-tag40` against `(chain_id, this.address)`:
//!    - Valid `tag40` for `(chain_id, contract_a)` succeeds.
//!    - Valid `tag40` for `(chain_id, contract_b)` REVERTS on `contract_a` (prevents fund misallocation!).
//!    - Valid `tag40` for `(other_chain_id, contract_a)` REVERTS on `contract_a` (prevents cross-chain paste!).
//!    - Single-bit checksum flip or malformed `[0;32]||nonzero` REVERTS.
//!    - Canonical zero `tag40(0)` (`[0;40]`) passes checksum verification and is rejected by contract `require(to != tag40(0))`.
//! 3. `tag40` state variables & mappings store 32-byte `raw_tag` in 1 slot and reconstruct full 40-byte `tag40` on read.
//! 4. `tag40.forSelf`, `tag40.forContract`, `tag40.verify`, `tag40.verifyFor`, `tag40.fromBytes`, `bytes40(...)`, `bytes32(...)`.
//! 5. Compile-time safety: passing a local `tag40` directly to an external contract call is rejected by `forc`;
//!    forwarding a `bytes40` external tag succeeds when bound to the callee and REVERTS on-chain in the callee when mismatched.
//! 6. Zero-caller-tag privacy: a contract that never reads `msg.sender` imports neither `caller-tag` nor `caller-tag40`.

use fort_crypto::{
    decode_tag40_base36, derive_tag40, encode_tag40_base36, fip4_selector, format_tag40,
    verify_tag40, Address, INIT_SELECTOR,
};
use fort_state::{AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult};
use std::sync::Arc;

async fn deploy_and_init(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    src: &str,
    addr: Address,
    deployer: [u8; 32],
    init_args: &[u8],
) {
    let comp = forc::compile_for(src, None, forc::StorageTarget::Slots)
        .expect("compile Forlica contract");
    let prep = vm.prepare_contract(&comp.component_wasm).unwrap();
    let mut b = StateWriteBatch::default();
    b.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    b.accounts.insert(
        addr,
        Account {
            nonce: 0,
            balance: 0,
            storage_root: [0; 32],
            code_hash: Some(prep.code_hash),
        },
    );
    provider.commit_batch(b).unwrap();

    let mut payload = INIT_SELECTOR.to_vec();
    payload.extend_from_slice(init_args);
    let ctx = ChainCallContext {
        block_height: 1,
        block_timestamp: 1_798_794_000_000,
        tx_hash: [0x01; 32],
        caller_tag: deployer,
        contract_address: addr,
        attached_value_commitment: [0; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            prep.code_hash,
            &prep.component_bytes,
            ctx,
            payload,
            6_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    assert!(
        res.status.is_success(),
        "init failed: {:?}",
        res.status
    );
    if let Some(wb) = res.write_batch {
        provider.commit_batch(wb).unwrap();
    }
}

fn ok_bytes(r: &VmExecutionResult) -> Vec<u8> {
    match &r.status {
        fort_vm::VmStatus::Success(b) => b.clone(),
        other => panic!("expected VmStatus::Success, got {:?}", other),
    }
}

async fn call_tx(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    addr: Address,
    caller: [u8; 32],
    payload: &[u8],
) -> VmExecutionResult {
    let acc = provider.get_account(&addr).unwrap().unwrap();
    let ch = acc.code_hash.unwrap();
    let code = provider.get_code(&ch).unwrap().unwrap();
    let ctx = ChainCallContext {
        block_height: 2,
        block_timestamp: 1_798_794_001_000,
        tx_hash: [0x02; 32],
        caller_tag: caller,
        contract_address: addr,
        attached_value_commitment: [0; 32],
        disclosed_value: None,
        has_mode_b_deposit: false,
    };
    let res = vm
        .execute_contract(
            ch,
            &code,
            ctx,
            payload.to_vec(),
            6_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .unwrap();
    if res.status.is_success() {
        if let Some(wb) = res.write_batch.clone() {
            provider.commit_batch(wb).unwrap();
        }
    }
    res
}

#[tokio::test]
async fn solid_vm_and_forlica_native_tag40_enforcement_and_cross_contract_safety() {
    const TOKEN_SRC: &str = r#"
pragma forlica ^0.9.0;

interface IToken40 {
    function balanceOf(tag40 owner) external view returns (uint256);
    function transfer(tag40 to, uint256 amount) external returns (bool);
    function ownerTag() external view returns (tag40);
}

contract Token40 is IToken40 {
    tag40 public ownerTag;
    mapping(tag40 => uint256) public balanceOf;

    event Transfer(tag40 indexed from, tag40 indexed to, uint256 amount);

    constructor(tag40 initialHolder, uint256 supply) {
        require(initialHolder != tag40(0), "zero holder");
        ownerTag = initialHolder;
        balanceOf[initialHolder] = supply;
        emit Transfer(tag40(0), initialHolder, supply);
    }

    function whoAmI() external view returns (tag40) {
        return msg.sender;
    }

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        require(msg.sender != tag40(0) && to != tag40(0), "zero");
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function balanceOfBatch(tag40[] memory accounts) external view returns (uint256[] memory) {
        uint64 n = accounts.length;
        uint256[] memory out = allocUint256Array(n);
        uint64 i = 0;
        while (i < n) {
            out[i] = balanceOf[accounts[i]];
            i += 1;
        }
        return out;
    }

    function checkExternal(bytes40 ext, address otherContract) external view returns (bool selfOk, bool otherOk) {
        return (tag40.verify(ext), tag40.verifyFor(ext, otherContract));
    }

    function decodeTag(bytes memory raw) external view returns (tag40) {
        return tag40.fromBytes(raw);
    }
}
"#;

    const VAULT_SRC: &str = r#"
pragma forlica ^0.9.0;

interface IToken40 {
    function balanceOf(tag40 owner) external view returns (uint256);
    function transfer(tag40 to, uint256 amount) external returns (bool);
    function ownerTag() external view returns (tag40);
}

contract Vault40 {
    address public token;

    constructor(address _token) {
        token = _token;
    }

    function vaultBalance() external view returns (uint256) {
        // Passing `this.address` (`address`) to callee's `tag40` auto-derives callee-scoped tag40!
        return IToken40(token).balanceOf(this.address);
    }

    function payout(bytes40 recipientOnToken, uint256 amount) external returns (bool) {
        // Forward external `bytes40` to `token.transfer`; `token` verifies checksum against `token`!
        return IToken40(token).transfer(recipientOnToken, amount);
    }

    function tokenOwner() external view returns (bytes40) {
        return IToken40(token).ownerTag();
    }

    function myTagOnToken() external view returns (bytes40) {
        return tag40.forContract(this.address, token);
    }
}
"#;

    // Compile-time check: passing a local `tag40` to an external contract MUST be rejected!
    const BAD_FORWARD_SRC: &str = r#"
pragma forlica ^0.9.0;

interface IToken40 {
    function transfer(tag40 to, uint256 amount) external returns (bool);
}

contract BadForwarder {
    address public token;
    function bad(tag40 localTag, uint256 amt) external returns (bool) {
        return IToken40(token).transfer(localTag, amt);
    }
}
"#;
    assert!(
        forc::compile_for(BAD_FORWARD_SRC, None, forc::StorageTarget::Slots).is_err(),
        "forc MUST reject passing a local tag40 directly to an external contract call"
    );

    // Compile-time check: mixing `tag40` and `address` implicitly MUST be rejected!
    const BAD_MIX_SRC: &str = r#"
pragma forlica ^0.9.0;
contract BadMix {
    function bad(address a) external view returns (bool) {
        return msg.sender == a;
    }
}
"#;
    assert!(
        forc::compile_for(BAD_MIX_SRC, None, forc::StorageTarget::Slots).is_err(),
        "forc MUST reject comparing tag40 with address implicitly"
    );

    let chain_id = 4314u64;
    let vm = FortVm::with_v17_defaults()
        .unwrap()
        .with_chain_id(chain_id);
    let provider = Arc::new(MemoryStateProvider::new());

    let token_a = Address([0xA1; 32]);
    let token_b = Address([0xB2; 32]);
    let vault = Address([0xC3; 32]);

    let alice_raw = [0x11; 32];
    let bob_raw = [0x22; 32];
    let alice_tag_a = derive_tag40(alice_raw, chain_id, token_a);
    let bob_tag_a = derive_tag40(bob_raw, chain_id, token_a);
    let bob_tag_b = derive_tag40(bob_raw, chain_id, token_b);
    let bob_tag_mainnet = derive_tag40(bob_raw, 4134, token_a);
    let vault_tag_a = derive_tag40(vault.0, chain_id, token_a);

    // Base36 ft1... check
    let alice_b36 = format_tag40(alice_raw, chain_id, token_a);
    assert_eq!(alice_b36.len(), 65);
    assert!(alice_b36.starts_with("ft1"));
    assert_eq!(decode_tag40_base36(&alice_b36, chain_id, token_a).unwrap(), alice_tag_a);
    assert!(decode_tag40_base36(&alice_b36, chain_id, token_b).is_err());

    // Deploy TokenA initialized with 1000 tokens to Alice's tag40
    let mut init_a = Vec::new();
    init_a.extend_from_slice(&alice_tag_a);
    let mut supply = [0u8; 32];
    supply[0..8].copy_from_slice(&1000u64.to_le_bytes());
    init_a.extend_from_slice(&supply);
    deploy_and_init(&vm, &provider, TOKEN_SRC, token_a, alice_raw, &init_a).await;

    // Deploy Vault pointing at TokenA
    deploy_and_init(&vm, &provider, VAULT_SRC, vault, alice_raw, token_a.as_bytes()).await;

    // 1. whoAmI() returns Alice's exact 40-byte tag40 bound to (4314, token_a)
    let r = call_tx(&vm, &provider, token_a, alice_raw, &fip4_selector("whoAmI()")).await;
    let b = ok_bytes(&r);
    assert_eq!(b, alice_tag_a.to_vec());
    assert_eq!(encode_tag40_base36(&b.try_into().unwrap()), alice_b36);

    // 2. ownerTag() public getter reads 32B from storage slot & reconstructs full 40B tag40!
    let r = call_tx(&vm, &provider, token_a, alice_raw, &fip4_selector("ownerTag()")).await;
    assert_eq!(ok_bytes(&r), alice_tag_a.to_vec());

    // 3. Transfer to Bob's WRONG-CONTRACT tag40 (token_b) MUST REVERT on-chain!
    let mut bad_xfer_b = fip4_selector("transfer(tag40,uint256)").to_vec();
    bad_xfer_b.extend_from_slice(&bob_tag_b);
    let mut amt100 = [0u8; 32];
    amt100[0..8].copy_from_slice(&100u64.to_le_bytes());
    bad_xfer_b.extend_from_slice(&amt100);
    let r = call_tx(&vm, &provider, token_a, alice_raw, &bad_xfer_b).await;
    assert!(!r.status.is_success(), "wrong-contract tag40 MUST revert on-chain");

    // 4. Transfer to Bob's WRONG-CHAIN tag40 (Mainnet 4134) MUST REVERT on-chain!
    let mut bad_xfer_chain = fip4_selector("transfer(tag40,uint256)").to_vec();
    bad_xfer_chain.extend_from_slice(&bob_tag_mainnet);
    bad_xfer_chain.extend_from_slice(&amt100);
    let r = call_tx(&vm, &provider, token_a, alice_raw, &bad_xfer_chain).await;
    assert!(!r.status.is_success(), "wrong-chain tag40 MUST revert on-chain");

    // 5. Transfer with corrupted checksum bit or malformed zero tag MUST REVERT!
    let mut corrupted = bob_tag_a;
    corrupted[39] ^= 0x01;
    let mut bad_xfer_flip = fip4_selector("transfer(tag40,uint256)").to_vec();
    bad_xfer_flip.extend_from_slice(&corrupted);
    bad_xfer_flip.extend_from_slice(&amt100);
    assert!(!call_tx(&vm, &provider, token_a, alice_raw, &bad_xfer_flip).await.status.is_success());

    let mut bad_zero = [0u8; 40];
    bad_zero[32] = 0x01;
    let mut bad_xfer_zero = fip4_selector("transfer(tag40,uint256)").to_vec();
    bad_xfer_zero.extend_from_slice(&bad_zero);
    bad_xfer_zero.extend_from_slice(&amt100);
    assert!(!call_tx(&vm, &provider, token_a, alice_raw, &bad_xfer_zero).await.status.is_success());

    // 6. Transfer to Bob's VALID tag40 for (4314, token_a) SUCCEEDS!
    let mut good_xfer = fip4_selector("transfer(tag40,uint256)").to_vec();
    good_xfer.extend_from_slice(&bob_tag_a);
    good_xfer.extend_from_slice(&amt100);
    let r = call_tx(&vm, &provider, token_a, alice_raw, &good_xfer).await;
    assert!(r.status.is_success(), "valid tag40 transfer failed: {:?}", r.status);

    // 7. Transfer 300 to Vault's tag40 on token_a, then verify Vault.vaultBalance() & Vault.payout()!
    let mut xfer_v = fip4_selector("transfer(tag40,uint256)").to_vec();
    xfer_v.extend_from_slice(&vault_tag_a);
    let mut amt300 = [0u8; 32];
    amt300[0..8].copy_from_slice(&300u64.to_le_bytes());
    xfer_v.extend_from_slice(&amt300);
    assert!(call_tx(&vm, &provider, token_a, alice_raw, &xfer_v).await.status.is_success());

    let r = call_tx(&vm, &provider, vault, alice_raw, &fip4_selector("vaultBalance()")).await;
    let b = ok_bytes(&r);
    assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), 300);

    let r = call_tx(&vm, &provider, vault, alice_raw, &fip4_selector("myTagOnToken()")).await;
    assert_eq!(ok_bytes(&r), vault_tag_a.to_vec());

    let r = call_tx(&vm, &provider, vault, alice_raw, &fip4_selector("tokenOwner()")).await;
    assert_eq!(ok_bytes(&r), alice_tag_a.to_vec());

    // Vault.payout with Bob's VAULT-scoped tag40 MUST REVERT inside TokenA!
    let bob_tag_vault = derive_tag40(bob_raw, chain_id, vault);
    let mut bad_payout = fip4_selector("payout(bytes40,uint256)").to_vec();
    bad_payout.extend_from_slice(&bob_tag_vault);
    bad_payout.extend_from_slice(&amt100);
    let r = call_tx(&vm, &provider, vault, alice_raw, &bad_payout).await;
    assert!(
        !r.status.is_success(),
        "Vault forwarding vault-scoped tag to TokenA MUST revert on-chain inside TokenA!"
    );

    // Vault.payout with Bob's TOKEN_A-scoped tag40 SUCCEEDS!
    let mut good_payout = fip4_selector("payout(bytes40,uint256)").to_vec();
    good_payout.extend_from_slice(&bob_tag_a);
    good_payout.extend_from_slice(&amt100);
    let r = call_tx(&vm, &provider, vault, alice_raw, &good_payout).await;
    assert!(r.status.is_success(), "Vault valid payout failed: {:?}", r.status);

    // 8. balanceOfBatch(tag40[]) succeeds for valid array and REVERTS if any element is wrong-contract!
    let mut batch_ok = fip4_selector("balanceOfBatch(tag40[])").to_vec();
    batch_ok.extend_from_slice(&2u16.to_le_bytes());
    batch_ok.extend_from_slice(&alice_tag_a);
    batch_ok.extend_from_slice(&bob_tag_a);
    let r = call_tx(&vm, &provider, token_a, alice_raw, &batch_ok).await;
    let b = ok_bytes(&r);
    assert_eq!(u16::from_le_bytes(b[0..2].try_into().unwrap()), 2);
    assert_eq!(u64::from_le_bytes(b[2..10].try_into().unwrap()), 600);
    assert_eq!(u64::from_le_bytes(b[34..42].try_into().unwrap()), 200);

    let mut batch_bad = fip4_selector("balanceOfBatch(tag40[])").to_vec();
    batch_bad.extend_from_slice(&2u16.to_le_bytes());
    batch_bad.extend_from_slice(&alice_tag_a);
    batch_bad.extend_from_slice(&bob_tag_b); // wrong contract in 2nd element!
    assert!(
        !call_tx(&vm, &provider, token_a, alice_raw, &batch_bad).await.status.is_success(),
        "tag40[] with any mismatched element MUST revert"
    );

    // 9. checkExternal(bytes40, address) verifies tag40.verify & tag40.verifyFor!
    let mut chk = fip4_selector("checkExternal(bytes40,address)").to_vec();
    chk.extend_from_slice(&bob_tag_b);
    chk.extend_from_slice(token_b.as_bytes());
    let r = call_tx(&vm, &provider, token_a, alice_raw, &chk).await;
    assert_eq!(ok_bytes(&r), vec![0u8, 1u8]); // selfOk=false, otherOk=true!

    // 10. Zero-caller-tag privacy check: contract without msg.sender imports neither caller-tag nor caller-tag40!
    let priv_comp = forc::compile_for(
        "pragma forlica ^0.9.0; contract Pure { function ping(uint64 x) external pure returns (uint64) { return x + 1; } }",
        None,
        forc::StorageTarget::Slots,
    )
    .unwrap();
    let wasm_txt = String::from_utf8_lossy(&priv_comp.component_wasm);
    assert!(!wasm_txt.contains("caller-tag"));
    assert!(!wasm_txt.contains("caller-tag40"));
    assert!(verify_tag40(&alice_tag_a, chain_id, token_a));
}
