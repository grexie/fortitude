//! Comprehensive Wave 1 + FIP-119 Integration & Security Test Suite:
//! - `contracts/FortitudeLiquidityPool.for` full lifecycle:
//!   * Mandatory 4-field public disclosure validation (all URL/whitespace/control-char rejections)
//!   * Direct issuer withdrawal (`issueAndWithdraw`, `destKind = 2`) & FIP-118 note decryption
//!   * Recipient-bound claims (`issueToRecipient` `destKind = 0` ML-DSA-65 & `destKind = 1` tag40)
//!     + partial/full cancellation of strictly unclaimed portion (`cancelUnclaimedIssuance`)
//!   * Permissionless `returnFort` + rejection of unsolicited empty-calldata `receive()`
//!   * Restricted on-chain FRC-20 LP custody (`registerIssuanceLpToken`, `returnLpTokens`,
//!     `redeemLpPosition` with live `FRC20` LP token + mock DEX router + malicious zero-FORT router guard)
//! - 8-contract `is_immutable_genesis_contract` delegate-call block
//! - Protocol V18 128 KiB deploy cap vs V17 64 KiB replay preservation
//! - P2-5 Host Pool 4 Sponsor Isolation (`FORT103F` unique DAO sponsor_id & `FORT103R` strict target)
//! - Host/VM `FIP-1967` canonical DAO proxy upgrade immutability guard (`IMPL` / `TIMELOCK` / `FROZEN` / `ADMIN`)
//! - `[HIGH-4]` `preflight_attached_value_call` parity (`DAO-002`, `MONETARY-002`, `MONETARY-008`, `payout_budget`)
//! - Mainnet `4134` & Maranaia `4314` Block-0 conservation (40M total / 3.85M float / 350K Dev /
//!   500K Liquidity / 4.175M @ 5y / 8M @ 10y) + height > 0 guard + `GET /supply` pool custody reporting

use fort_crypto::{
    derive_tag40, fip4_selector, sha3_256, Address, EncryptedNote, PqKeypair, ShieldedWallet,
    SigAlg, FIP1967_ADMIN_SLOT, FIP1967_FROZEN_SLOT, FIP1967_IMPLEMENTATION_SLOT,
    FIP1967_TIMELOCK_SLOT, INIT_SELECTOR, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    rpc::{start_rpc_server, RpcQueueConfig},
    types::{
        default_genesis_hash, FeeSponsorAuth, ShieldedTxBody, TxBody, TxEnvelope, TxKind,
        TxWitness,
    },
    upgrade::{ProtocolParams, ProtocolSchedule, PROTOCOL_VERSION_V18_095},
    FortNode, NodeConfig,
};
use fort_state::{
    treasury::{
        advisory_pool_address_for_chain, dao_treasury_address_for_chain,
        default_grants_dao_authority_tag_for_chain, default_liquidity_pool_admin_tag_for_chain,
        encode_fip103_sponsor_fund_payload_v2, encode_fip103_sponsor_reclaim_payload,
        fip103_sponsor_registry_address, investor_pool_address_for_chain,
        liquidity_pool_address_for_chain, MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID,
    },
    vesting::{
        vested, ADVISORY_POOL_CAP, CAPS, FORT, GREXIE_GENESIS_EMITTED_FORT,
        GREXIE_POOLS_TOTAL_CAP, INVESTOR_POOL_CAP, LIQUIDITY_POOL_CAP, ROLE0_INITIAL_RELEASE_FORT,
        TERM_MS_10Y, TOTAL_GENESIS_VESTING_FORT,
    },
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, SponsorBudget,
    SponsorBudgetMeta, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{
    is_immutable_genesis_contract, ChainCallContext, FortVm, VmStatus, MAX_DEPLOY_CODE_BYTES_V17,
    MAX_DEPLOY_CODE_BYTES_V18,
};
use std::sync::Arc;

const VALID_URL: &str = "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/disclosures/2027-01-mm.md";
const REG_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
const REG_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");

async fn deploy_test_registry_fip119(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    chain_id: u64,
    genesis_hash: [u8; 32],
    entries: &[(Address, [u8; 32])],
    t0: u64,
) -> Address {
    let reg_addr = fort_state::treasury::grexie_authority_registry_address_for_chain(chain_id);
    let reg_impl = fort_state::treasury::grexie_authority_registry_impl_address_for_chain(chain_id);
    let prep_p = vm.prepare_contract_onchain(REG_PROXY_WASM).unwrap();
    let prep_i = vm.prepare_contract_onchain(REG_IMPL_WASM).unwrap();
    let mut b = StateWriteBatch::default();
    b.code.insert(prep_p.code_hash, prep_p.component_bytes.clone());
    b.code.insert(prep_i.code_hash, prep_i.component_bytes.clone());
    b.accounts.insert(reg_addr, Account { balance: 0, code_hash: Some(prep_p.code_hash), ..Default::default() });
    b.accounts.insert(reg_impl, Account { balance: 0, code_hash: Some(prep_i.code_hash), ..Default::default() });
    provider.commit_batch(b).unwrap();

    let reg_op = [0x91u8; 32];
    let mut lock_pl = INIT_SELECTOR.to_vec();
    lock_pl.extend_from_slice(&0u64.to_le_bytes());
    assert!(exec_call(provider, vm, prep_i.code_hash, &prep_i.component_bytes, reg_impl, reg_op, 0, t0, None, lock_pl).await.status.is_success());

    let dev_wallet = ShieldedWallet::generate().unwrap();
    let pa = dev_wallet.payment_address();
    let mut dev_dest = Vec::with_capacity(1601);
    dev_dest.extend_from_slice(&pa.spend_pk);
    dev_dest.push(pa.kem_alg as u8);
    dev_dest.extend_from_slice(&pa.viewing_ek);
    let mut packed_entries = Vec::new();
    packed_entries.extend_from_slice(reg_addr.as_bytes());
    packed_entries.extend_from_slice(&derive_tag40(reg_op, chain_id, reg_addr));
    for (addr, op) in entries {
        packed_entries.extend_from_slice(addr.as_bytes());
        packed_entries.extend_from_slice(&derive_tag40(*op, chain_id, *addr));
    }

    let mut reg_init = fip4_selector("initGenesis(u64,bytes,bytes,u8,bytes)").to_vec();
    reg_init.extend_from_slice(&chain_id.to_le_bytes());
    reg_init.extend_from_slice(&encode_bytes(&dev_dest));
    reg_init.extend_from_slice(&encode_bytes(&packed_entries));
    reg_init.push(0u8);
    reg_init.extend_from_slice(&encode_bytes(&[]));

    let mut ctor = INIT_SELECTOR.to_vec();
    ctor.extend_from_slice(reg_impl.as_bytes());
    ctor.extend_from_slice(&encode_bytes(&reg_init));
    assert!(exec_call(provider, vm, prep_p.code_hash, &prep_p.component_bytes, reg_addr, reg_op, 0, t0, None, ctor).await.status.is_success());

    let mut bind = fip4_selector("initWithGenesis(bytes32)").to_vec();
    bind.extend_from_slice(&genesis_hash);
    assert!(exec_call(provider, vm, prep_p.code_hash, &prep_p.component_bytes, reg_addr, reg_op, 0, t0, None, bind).await.status.is_success());
    reg_addr
}

fn encode_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(2 + b.len());
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    out
}

fn encode_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + b.len());
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    out
}

fn seal_fip118_envelope(
    wallet: &ShieldedWallet,
    amount: u128,
    memo: &[u8],
) -> (fort_crypto::ShieldedNote, Vec<u8>) {
    let (note, enc) = EncryptedNote::seal(
        &wallet.payment_address(),
        amount,
        NATIVE_FORT_ASSET_ID,
        memo,
    )
    .expect("seal FIP-118 ML-KEM-1024 envelope");
    let mut env = Vec::with_capacity(1813);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.push(enc.kem_alg);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1813);
    (note, env)
}

fn sign_flp_bind_pop(
    kp: &PqKeypair,
    chain_id: u64,
    genesis_hash: [u8; 32],
    pool_addr: Address,
    caller_tag: [u8; 32],
    recipient_addr: Address,
) -> Vec<u8> {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:flp:bind:v1:");
    pre.extend_from_slice(&chain_id.to_le_bytes());
    pre.extend_from_slice(&genesis_hash);
    pre.extend_from_slice(pool_addr.as_bytes());
    pre.extend_from_slice(&caller_tag);
    pre.extend_from_slice(recipient_addr.as_bytes());
    let dg = sha3_256(&pre);
    let mut full_msg = Vec::new();
    full_msg.extend_from_slice(b"fort:msg:v1:fort:flp:bind:v1:");
    full_msg.extend_from_slice(hex::encode(dg).as_bytes());
    kp.sign(&full_msg).expect("ML-DSA-65 sign")
}

async fn exec_call(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    code_hash: [u8; 32],
    component: &[u8],
    contract: Address,
    caller: [u8; 32],
    height: u64,
    ts_ms: u64,
    attached_value: Option<u128>,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let res = vm
        .execute_contract(
            code_hash,
            component,
            ChainCallContext {
                block_height: height,
                block_timestamp: ts_ms,
                tx_hash: sha3_256(
                    &[&height.to_le_bytes()[..], &ts_ms.to_le_bytes()[..], &caller[..]].concat(),
                ),
                caller_tag: caller,
                contract_address: contract,
                attached_value_commitment: [0; 32],
                disclosed_value: attached_value,
                has_mode_b_deposit: false,
            },
            payload,
            8_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("execute_contract");
    if res.status.is_success() {
        if let Some(wb) = res.write_batch.clone() {
            provider.commit_batch(wb).expect("commit_batch");
        }
    }
    res
}

async fn call_view(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    code_hash: [u8; 32],
    component: &[u8],
    contract: Address,
    ts_ms: u64,
    payload: Vec<u8>,
) -> Vec<u8> {
    let res = vm
        .execute_contract(
            code_hash,
            component,
            ChainCallContext {
                block_height: 999,
                block_timestamp: ts_ms,
                tx_hash: sha3_256(b"view"),
                caller_tag: [0; 32],
                contract_address: contract,
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
            },
            payload,
            6_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("view execute_contract");
    match res.status {
        VmStatus::Success(out) => out,
        other => panic!("view failed: {other:?}"),
    }
}

fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap())
}

fn read_u128_le(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[0..16].try_into().unwrap())
}

fn build_issue_and_withdraw(
    kind: u8,
    venue: &str,
    recipient_name: &str,
    reason: &str,
    url: &str,
    hash: [u8; 32],
    amount: u128,
    envelope: &[u8],
) -> Vec<u8> {
    let mut pl = fip4_selector(
        "issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)",
    )
    .to_vec();
    pl.push(kind);
    pl.extend_from_slice(&encode_string(venue));
    pl.extend_from_slice(&encode_string(recipient_name));
    pl.extend_from_slice(&encode_string(reason));
    pl.extend_from_slice(&encode_string(url));
    pl.extend_from_slice(&hash);
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&encode_bytes(envelope));
    pl
}

fn build_issue_to_recipient(
    kind: u8,
    venue: &str,
    dest_kind: u8,
    dest_id: [u8; 32],
    recipient_name: &str,
    reason: &str,
    url: &str,
    hash: [u8; 32],
    amount: u128,
) -> Vec<u8> {
    let mut pl = fip4_selector(
        "issueToRecipient(u8,string,u8,bytes32,string,string,string,bytes32,uint128)",
    )
    .to_vec();
    pl.push(kind);
    pl.extend_from_slice(&encode_string(venue));
    pl.push(dest_kind);
    pl.extend_from_slice(&dest_id);
    pl.extend_from_slice(&encode_string(recipient_name));
    pl.extend_from_slice(&encode_string(reason));
    pl.extend_from_slice(&encode_string(url));
    pl.extend_from_slice(&hash);
    pl.extend_from_slice(&amount.to_le_bytes());
    pl
}

#[tokio::test]
async fn fip119_liquidity_pool_disclosure_claims_returns_and_lp_custody() {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/FortitudeLiquidityPool.for"
    ))
    .expect("read FortitudeLiquidityPool.for");

    // Verify ZERO hardcoded specific exchange venue strings in source!
    let lower = src.to_ascii_lowercase();
    for forbidden in ["okx", "binance", "kraken", "bybit", "hyperliquid", "coinbase"] {
        assert!(
            !lower.contains(forbidden),
            "FortitudeLiquidityPool.for must not hardcode exchange venue '{forbidden}'"
        );
    }

    let compiled = forc::compile_for(&src, None, forc::StorageTarget::Slots)
        .expect("compile FortitudeLiquidityPool.for");
    assert!(
        compiled.component_wasm.len() <= MAX_DEPLOY_CODE_BYTES_V18
            && compiled.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES_V18
    );

    let chain_id = MAINNET_CHAIN_ID;
    let genesis_hash = sha3_256(b"fort:test:fip119:genesis:v1");
    let pool_addr = liquidity_pool_address_for_chain(chain_id);
    let issuer_wallet = ShieldedWallet::generate().unwrap();
    let issuer_tag = issuer_wallet.derive_caller_tag(&pool_addr, None);
    let _issuer_tag40 = derive_tag40(issuer_tag, chain_id, pool_addr);
    let outsider_tag = sha3_256(b"outsider-caller");

    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, genesis_hash);
    let prep = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        pool_addr,
        Account {
            balance: LIQUIDITY_POOL_CAP,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    seed.custody_updates.insert(
        pool_addr,
        ContractCustodyState {
            custody_balance: LIQUIDITY_POOL_CAP,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    provider.commit_batch(seed).unwrap();

    let t0 = 1_800_000_000_000u64;
    let reg_addr = deploy_test_registry_fip119(
        &provider,
        &vm,
        chain_id,
        genesis_hash,
        &[(pool_addr, issuer_tag)],
        t0,
    )
    .await;

    // 1. Constructor & Stage 3 initWithGenesis
    let mut ctor = INIT_SELECTOR.to_vec();
    ctor.extend_from_slice(&chain_id.to_le_bytes());
    ctor.extend_from_slice(reg_addr.as_bytes());
    ctor.extend_from_slice(&LIQUIDITY_POOL_CAP.to_le_bytes());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 0, t0, None, ctor).await.status.is_success());

    // Outflows MUST fail before initWithGenesis!
    let (_, pre_env) = seal_fip118_envelope(&issuer_wallet, 1_000 * FORT, b"pre-bind");
    let pre_pl = build_issue_and_withdraw(
        1,
        "Spot Venue A",
        "Desk A",
        "Pre-genesis attempt",
        VALID_URL,
        sha3_256(b"doc"),
        1_000 * FORT,
        &pre_env,
    );
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 1, t0, None, pre_pl).await.status.is_success(),
        "outflow must revert before initWithGenesis"
    );

    // Non-issuer initWithGenesis MUST revert; issuer initWithGenesis succeeds once!
    let mut bind_pl = fip4_selector("initWithGenesis(bytes32)").to_vec();
    bind_pl.extend_from_slice(&genesis_hash);
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 0, t0, None, bind_pl.clone()).await.status.is_success());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 0, t0, None, bind_pl.clone()).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 1, t0, None, bind_pl).await.status.is_success());

    // Verify FRC-165 supportsInterface
    for (iface, expected) in [
        ([0x80, 0xad, 0xa4, 0x1b], true),  // IFRC165
        ([0x6f, 0x8e, 0x3f, 0x01], true),  // IFortitudeLiquidityPool
        ([0xff, 0xff, 0xff, 0xff], false), // invalid
    ] {
        let mut sup = fip4_selector("supportsInterface(bytes4)").to_vec();
        sup.extend_from_slice(&iface);
        let out = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0, sup).await;
        assert_eq!(out, vec![u8::from(expected)]);
    }

    // 2. Exhaustive 4-field disclosure validation rejections!
    let doc_hash = sha3_256(b"canonical-rationale-markdown");
    let (_, env10k) = seal_fip118_envelope(&issuer_wallet, 10_000 * FORT, b"test");

    let bad_urls = [
        "http://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md",
        "https://gitlab.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md",
        "https://github.com/grexie/fortitude/blob/main/disclosures/a.md",
        "https://github.com/grexie/fortitude/tree/0123456789abcdef0123456789abcdef01234567/a.md",
        "https://github.com/grexie/fortitude/blob/0123456789ABCDEF0123456789abcdef01234567/a.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef0123456/a.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef012345678/a.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md?raw=1",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md#L1",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a//b.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a/./b.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a/../b.md",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md/",
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/a b.md",
        "https://github.com/../fortitude/blob/0123456789abcdef0123456789abcdef01234567/a.md",
        "https://github.com/grexie/../blob/0123456789abcdef0123456789abcdef01234567/a.md",
    ];
    for bad_url in bad_urls {
        let pl = build_issue_and_withdraw(
            1,
            "",
            "Liquidity Partner Alpha",
            "Market depth support",
            bad_url,
            doc_hash,
            10_000 * FORT,
            &env10k,
        );
        assert!(
            !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 2, t0, None, pl).await.status.is_success(),
            "rationaleUrl MUST be rejected: {bad_url}"
        );
    }

    // Bad kinds, whitespace/control chars in recipientName/reason/venue, zero hash, zero/excess amount, non-issuer
    let long_venue = "v".repeat(65);
    let long_name = "n".repeat(129);
    let long_reason = "r".repeat(513);
    let bad_disclosures: Vec<(u8, &str, &str, &str, [u8; 32], u128, [u8; 32])> = vec![
        (0, "", "Alpha", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (5, "", "Alpha", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, &long_venue, "Alpha", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "bad\nvenue", "Alpha", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "     ", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "\t\r\n", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha\x00Desk", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha\nDesk", "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", &long_name, "valid", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", "", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", "   \t\r\n  ", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", "bad\x07reason", doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", &long_reason, doc_hash, 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", "valid", [0u8; 32], 10_000 * FORT, issuer_tag),
        (1, "", "Alpha", "valid", doc_hash, 0, issuer_tag),
        (1, "", "Alpha", "valid", doc_hash, LIQUIDITY_POOL_CAP + 1, issuer_tag),
        (1, "", "Alpha", "valid", doc_hash, 10_000 * FORT, outsider_tag),
    ];
    for (idx, (kind, venue, name, reason, hash, amt, caller)) in bad_disclosures.into_iter().enumerate() {
        let pl = build_issue_and_withdraw(kind, venue, name, reason, VALID_URL, hash, amt, &env10k);
        assert!(
            !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, caller, 3 + idx as u64, t0, None, pl).await.status.is_success(),
            "bad disclosure case {idx} MUST revert"
        );
    }

    // 3. Mode 1: Direct issuer withdrawal (`issueAndWithdraw`, `destKind = 2`)
    let amt1 = 100_000 * FORT;
    let (note1, env1) = seal_fip118_envelope(&issuer_wallet, amt1, b"flp:iss1");
    let pl1 = build_issue_and_withdraw(
        2,
        "Tier-1 Spot Venue",
        "Grexie Liquidity Operations",
        "Initial order-book depth seeding for launch",
        VALID_URL,
        doc_hash,
        amt1,
        &env1,
    );
    let r1 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 30, t0 + 1_000, None, pl1).await;
    let VmStatus::Success(out1) = &r1.status else {
        panic!("issueAndWithdraw failed: {:?}", r1.status);
    };
    assert_eq!(read_u64_le(out1), 1);
    assert_eq!(r1.custody_emitted_total, amt1);
    let wb1 = r1.write_batch.as_ref().unwrap();
    assert_eq!(wb1.new_notes.len(), 1);
    assert_eq!(wb1.new_notes[0].0, note1.commitment());
    let opened1 = issuer_wallet.try_open_note(&wb1.new_notes[0].0, &wb1.new_notes[0].1).unwrap();
    assert_eq!(opened1.value, amt1);

    let avail1 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 1_000, fip4_selector("availableFort()").to_vec()).await;
    assert_eq!(read_u128_le(&avail1), 400_000 * FORT);

    // Cannot cancel a direct issuer withdrawal (already 100% claimed)!
    let mut cancel1 = fip4_selector("cancelUnclaimedIssuance(u64)").to_vec();
    cancel1.extend_from_slice(&1u64.to_le_bytes());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 31, t0 + 2_000, None, cancel1).await.status.is_success());

    // 4. Mode 2a: Recipient-bound `destKind == 0` (`fort1...` ML-DSA-65) + bindAndClaimIssuance + partial cancel!
    let mm_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mm_addr = mm_kp.address();
    let mm_wallet = ShieldedWallet::generate().unwrap();
    let mm_tag = mm_wallet.derive_caller_tag(&pool_addr, None);
    let amt2 = 150_000 * FORT;
    let pl2 = build_issue_to_recipient(
        1,
        "Global OTC",
        0,
        mm_addr.0,
        "Market Maker Alpha",
        "12-month spot liquidity loan agreement",
        VALID_URL,
        doc_hash,
        amt2,
    );
    let r2 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 32, t0 + 3_000, None, pl2).await;
    let VmStatus::Success(out2) = &r2.status else {
        panic!("issueToRecipient (destKind=0) failed: {:?}", r2.status);
    };
    assert_eq!(read_u64_le(out2), 2);
    // Available dropped by 150K (reserved), custody still 400K
    let avail2 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 3_000, fip4_selector("availableFort()").to_vec()).await;
    assert_eq!(read_u128_le(&avail2), 250_000 * FORT);

    // Unbound claim MUST revert; wrong-chain PoP MUST revert!
    let (_, env2_part) = seal_fip118_envelope(&mm_wallet, 60_000 * FORT, b"flp:mm:part1");
    let mut bad_claim = fip4_selector("claimIssuance(u64,uint128,bytes)").to_vec();
    bad_claim.extend_from_slice(&2u64.to_le_bytes());
    bad_claim.extend_from_slice(&(60_000 * FORT).to_le_bytes());
    bad_claim.extend_from_slice(&encode_bytes(&env2_part));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, mm_tag, 33, t0 + 4_000, None, bad_claim).await.status.is_success());

    let bad_sig = sign_flp_bind_pop(&mm_kp, MARANAIA_CHAIN_ID, genesis_hash, pool_addr, mm_tag, mm_addr);
    let mut bad_bac = fip4_selector("bindAndClaimIssuance(u64,bytes,bytes,uint128,bytes)").to_vec();
    bad_bac.extend_from_slice(&2u64.to_le_bytes());
    bad_bac.extend_from_slice(&encode_bytes(&mm_kp.pubkey));
    bad_bac.extend_from_slice(&encode_bytes(&bad_sig));
    bad_bac.extend_from_slice(&(60_000 * FORT).to_le_bytes());
    bad_bac.extend_from_slice(&encode_bytes(&env2_part));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, mm_tag, 34, t0 + 4_000, None, bad_bac).await.status.is_success());

    // Valid bindAndClaimIssuance for 60,000 FORT succeeds!
    let good_sig = sign_flp_bind_pop(&mm_kp, chain_id, genesis_hash, pool_addr, mm_tag, mm_addr);
    let mut good_bac = fip4_selector("bindAndClaimIssuance(u64,bytes,bytes,uint128,bytes)").to_vec();
    good_bac.extend_from_slice(&2u64.to_le_bytes());
    good_bac.extend_from_slice(&encode_bytes(&mm_kp.pubkey));
    good_bac.extend_from_slice(&encode_bytes(&good_sig));
    good_bac.extend_from_slice(&(60_000 * FORT).to_le_bytes());
    good_bac.extend_from_slice(&encode_bytes(&env2_part));
    let r_bac = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, mm_tag, 35, t0 + 5_000, None, good_bac).await;
    assert!(r_bac.status.is_success(), "bindAndClaimIssuance failed: {:?}", r_bac.status);
    assert_eq!(r_bac.custody_emitted_total, 60_000 * FORT);

    // Issuer cancels remaining unclaimed 90,000 FORT -> available jumps 250K -> 340K, already-claimed 60K untouched!
    let mut cancel2 = fip4_selector("cancelUnclaimedIssuance(u64)").to_vec();
    cancel2.extend_from_slice(&2u64.to_le_bytes());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 36, t0 + 6_000, None, cancel2.clone()).await.status.is_success());
    let r_c2 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 37, t0 + 6_000, None, cancel2).await;
    let VmStatus::Success(c2_out) = &r_c2.status else { panic!("cancel failed") };
    assert_eq!(read_u128_le(c2_out), 90_000 * FORT);
    let avail_after_c2 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 6_000, fip4_selector("availableFort()").to_vec()).await;
    assert_eq!(read_u128_le(&avail_after_c2), 340_000 * FORT);

    // Further claim on cancelled issuance MUST revert!
    let (_, env2_more) = seal_fip118_envelope(&mm_wallet, 1_000 * FORT, b"after-cancel");
    let mut claim_after_cancel = fip4_selector("claimIssuance(u64,uint128,bytes)").to_vec();
    claim_after_cancel.extend_from_slice(&2u64.to_le_bytes());
    claim_after_cancel.extend_from_slice(&(1_000 * FORT).to_le_bytes());
    claim_after_cancel.extend_from_slice(&encode_bytes(&env2_more));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, mm_tag, 38, t0 + 7_000, None, claim_after_cancel).await.status.is_success());

    // 5. Mode 2b: Recipient-bound `destKind == 1` (`tag40` direct)
    let dex_wallet = ShieldedWallet::generate().unwrap();
    let dex_tag = dex_wallet.derive_caller_tag(&pool_addr, None);
    let amt3 = 40_000 * FORT;
    let pl3 = build_issue_to_recipient(
        3,
        "On-Chain AMM",
        1,
        dex_tag,
        "DEX Pool Bootstrapper",
        "Initial AMM liquidity pool seeding",
        VALID_URL,
        doc_hash,
        amt3,
    );
    let r3 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 39, t0 + 8_000, None, pl3).await;
    assert!(r3.status.is_success());
    let (_, env3) = seal_fip118_envelope(&dex_wallet, amt3, b"flp:dex");
    let mut claim3 = fip4_selector("claimIssuance(u64,uint128,bytes)").to_vec();
    claim3.extend_from_slice(&3u64.to_le_bytes());
    claim3.extend_from_slice(&amt3.to_le_bytes());
    claim3.extend_from_slice(&encode_bytes(&env3));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 40, t0 + 9_000, None, claim3.clone()).await.status.is_success());
    let r_c3 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, dex_tag, 41, t0 + 9_000, None, claim3).await;
    assert!(r_c3.status.is_success());
    // Now total disbursed = 100K + 60K + 40K = 200K; available = 300K!

    // 6. Permissionless `returnFort` (partial + full) & reject unsolicited empty-calldata `receive()`!
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 42, t0 + 10_000, Some(5_000 * FORT), vec![]).await.status.is_success(),
        "unsolicited empty-calldata receive() outside redeemLpPosition MUST revert"
    );
    let mut ret_pl = fip4_selector("returnFort(u64)").to_vec();
    ret_pl.extend_from_slice(&2u64.to_le_bytes());
    let r_ret = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 43, t0 + 11_000, Some(25_000 * FORT), ret_pl.clone()).await;
    assert!(r_ret.status.is_success(), "permissionless partial returnFort failed: {:?}", r_ret.status);
    let r_ret2 = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 44, t0 + 12_000, Some(35_000 * FORT), ret_pl).await;
    assert!(r_ret2.status.is_success(), "permissionless full returnFort failed: {:?}", r_ret2.status);
    // Available is now 300K + 60K = 360K!
    let avail_after_ret = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 12_000, fip4_selector("availableFort()").to_vec()).await;
    assert_eq!(read_u128_le(&avail_after_ret), 360_000 * FORT);

    // 7. Restricted on-chain FRC-20 LP custody (`registerIssuanceLpToken`, `returnLpTokens`, `redeemLpPosition`)!
    let frc20_src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/forlica/FRC20.for"
    ))
    .expect("read FRC20.for");
    let frc20_c = forc::compile_for(&frc20_src, Some("FRC20"), forc::StorageTarget::Slots).unwrap();
    let prep_lp = vm.prepare_contract_onchain(&frc20_c.component_wasm).unwrap();
    let lp_addr = Address(sha3_256(b"fort:test:fip119:lp-token"));

    const MOCK_ROUTER_SRC: &str = r#"
pragma forlica ^0.9.0;
interface IFRC20 {
    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool);
}
contract MockLpRouter {
    address public lpToken;
    constructor(address _lp) {
        lpToken = _lp;
    }
    function fundCustody() external {
        custody.accept();
    }
    function redeemHonest(address pool, uint256 lpAmt, uint128 fortOut) external {
        require(IFRC20(lpToken).transferFrom(tag40.forContract(pool, lpToken), tag40.forContract(this.address, lpToken), lpAmt), "tf");
        callContract(pool, "", fortOut);
    }
    function redeemZeroFortSteal(address pool, uint256 lpAmt, bytes40 thiefTag) external {
        require(IFRC20(lpToken).transferFrom(tag40.forContract(pool, lpToken), thiefTag, lpAmt), "tf");
    }
}
"#;
    let router_c = forc::compile_for(MOCK_ROUTER_SRC, Some("MockLpRouter"), forc::StorageTarget::Slots)
        .expect("compile MockLpRouter");
    let prep_router = vm.prepare_contract_onchain(&router_c.component_wasm).unwrap();
    let router_addr = Address(sha3_256(b"fort:test:fip119:dex-router"));

    let lp_minter_tag = sha3_256(b"lp-minter");
    let lp_minter_t40 = derive_tag40(lp_minter_tag, chain_id, lp_addr);
    let mut deploy_lp_router = StateWriteBatch::default();
    deploy_lp_router.code.insert(prep_lp.code_hash, prep_lp.component_bytes.clone());
    deploy_lp_router.accounts.insert(lp_addr, Account { balance: 0, code_hash: Some(prep_lp.code_hash), ..Default::default() });
    deploy_lp_router.code.insert(prep_router.code_hash, prep_router.component_bytes.clone());
    deploy_lp_router.accounts.insert(router_addr, Account { balance: 50_000 * FORT, code_hash: Some(prep_router.code_hash), ..Default::default() });
    deploy_lp_router.custody_updates.insert(
        router_addr,
        ContractCustodyState { custody_balance: 50_000 * FORT, reserved_total: 0, active_bucket_count: 0 },
    );
    provider.commit_batch(deploy_lp_router).unwrap();

    // Init FRC20 LP token with 1,000 * 10^18 LP supply
    let mut lp_ctor = INIT_SELECTOR.to_vec();
    lp_ctor.extend_from_slice(&encode_string("FORT-USD LP"));
    lp_ctor.extend_from_slice(&encode_string("FLP"));
    lp_ctor.push(18u8);
    lp_ctor.extend_from_slice(&encode_string("https://fortitude.grexie.com/lp.svg"));
    let lp_supply: u128 = 1_000 * FORT;
    lp_ctor.extend_from_slice(&lp_supply.to_le_bytes());
    lp_ctor.extend_from_slice(&[0u8; 16]);
    lp_ctor.extend_from_slice(&lp_minter_t40);
    assert!(exec_call(&provider, &vm, prep_lp.code_hash, &prep_lp.component_bytes, lp_addr, lp_minter_tag, 45, t0 + 13_000, None, lp_ctor).await.status.is_success());

    // Init MockLpRouter
    let mut r_ctor = INIT_SELECTOR.to_vec();
    r_ctor.extend_from_slice(lp_addr.as_bytes());
    assert!(exec_call(&provider, &vm, prep_router.code_hash, &prep_router.component_bytes, router_addr, lp_minter_tag, 46, t0 + 13_000, None, r_ctor).await.status.is_success());

    // Register LP token for issuance 3 (issuer only)
    let mut reg_lp = fip4_selector("registerIssuanceLpToken(u64,address)").to_vec();
    reg_lp.extend_from_slice(&3u64.to_le_bytes());
    reg_lp.extend_from_slice(lp_addr.as_bytes());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 47, t0 + 14_000, None, reg_lp.clone()).await.status.is_success());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 48, t0 + 14_000, None, reg_lp).await.status.is_success());

    // Transfer 250 LP tokens to FortitudeLiquidityPool and call permissionless `returnLpTokens`!
    let lp_sent: u128 = 250 * FORT;
    let pool_on_lp_t40 = derive_tag40(pool_addr.0, chain_id, lp_addr);
    let mut xfer_lp = fip4_selector("transfer(tag40,uint256)").to_vec();
    xfer_lp.extend_from_slice(&pool_on_lp_t40);
    xfer_lp.extend_from_slice(&lp_sent.to_le_bytes());
    xfer_lp.extend_from_slice(&[0u8; 16]);
    assert!(exec_call(&provider, &vm, prep_lp.code_hash, &prep_lp.component_bytes, lp_addr, lp_minter_tag, 49, t0 + 15_000, None, xfer_lp).await.status.is_success());

    let mut ret_lp = fip4_selector("returnLpTokens(u64,address)").to_vec();
    ret_lp.extend_from_slice(&3u64.to_le_bytes());
    ret_lp.extend_from_slice(lp_addr.as_bytes());
    let r_ret_lp = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 50, t0 + 15_000, None, ret_lp.clone()).await;
    assert!(r_ret_lp.status.is_success(), "returnLpTokens failed: {:?}", r_ret_lp.status);
    // Second call with 0 delta MUST revert!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 51, t0 + 15_000, None, ret_lp).await.status.is_success());

    // Malicious router trying to steal LP tokens with 0 FORT returned MUST REVERT!
    let thief_on_lp_t40 = derive_tag40(issuer_tag, chain_id, lp_addr);
    let mut steal_cd = fip4_selector("redeemZeroFortSteal(address,uint256,bytes40)").to_vec();
    steal_cd.extend_from_slice(pool_addr.as_bytes());
    steal_cd.extend_from_slice(&lp_sent.to_le_bytes());
    steal_cd.extend_from_slice(&[0u8; 16]);
    steal_cd.extend_from_slice(&thief_on_lp_t40);
    let mut bad_redeem = fip4_selector("redeemLpPosition(u64,address,address,bytes)").to_vec();
    bad_redeem.extend_from_slice(&3u64.to_le_bytes());
    bad_redeem.extend_from_slice(lp_addr.as_bytes());
    bad_redeem.extend_from_slice(router_addr.as_bytes());
    bad_redeem.extend_from_slice(&encode_bytes(&steal_cd));
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 52, t0 + 16_000, None, bad_redeem).await.status.is_success(),
        "redeemLpPosition MUST revert if router returns 0 native FORT"
    );

    // Calling lpToken directly as router MUST REVERT!
    let mut self_tok_redeem = fip4_selector("redeemLpPosition(u64,address,address,bytes)").to_vec();
    self_tok_redeem.extend_from_slice(&3u64.to_le_bytes());
    self_tok_redeem.extend_from_slice(lp_addr.as_bytes());
    self_tok_redeem.extend_from_slice(lp_addr.as_bytes());
    self_tok_redeem.extend_from_slice(&encode_bytes(&[0x11, 0x22, 0x33, 0x44]));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 53, t0 + 16_000, None, self_tok_redeem).await.status.is_success());

    // Honest DEX Router redeems 250 LP -> returns 42,000 FORT (40K principal + 2K LP fee yield!) via receive()!
    let fort_yield = 42_000 * FORT;
    let mut honest_cd = fip4_selector("redeemHonest(address,uint256,uint128)").to_vec();
    honest_cd.extend_from_slice(pool_addr.as_bytes());
    honest_cd.extend_from_slice(&lp_sent.to_le_bytes());
    honest_cd.extend_from_slice(&[0u8; 16]);
    honest_cd.extend_from_slice(&fort_yield.to_le_bytes());
    let mut good_redeem = fip4_selector("redeemLpPosition(u64,address,address,bytes)").to_vec();
    good_redeem.extend_from_slice(&3u64.to_le_bytes());
    good_redeem.extend_from_slice(lp_addr.as_bytes());
    good_redeem.extend_from_slice(router_addr.as_bytes());
    good_redeem.extend_from_slice(&encode_bytes(&honest_cd));
    // Non-issuer cannot redeem
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, outsider_tag, 54, t0 + 17_000, None, good_redeem.clone()).await.status.is_success());
    let r_red = exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, issuer_tag, 55, t0 + 17_000, None, good_redeem).await;
    let VmStatus::Success(red_out) = &r_red.status else {
        panic!("honest redeemLpPosition failed: {:?}", r_red.status);
    };
    assert_eq!(read_u128_le(red_out), fort_yield);

    // Pool availableFort jumped from 360K -> 402K, tracked LP holding dropped to 0, router allowance reset to 0!
    let avail_final = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 17_000, fip4_selector("availableFort()").to_vec()).await;
    assert_eq!(read_u128_le(&avail_final), 402_000 * FORT);
    let mut hold_q = fip4_selector("getIssuanceLpHolding(u64,address)").to_vec();
    hold_q.extend_from_slice(&3u64.to_le_bytes());
    hold_q.extend_from_slice(lp_addr.as_bytes());
    let hold_out = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 17_000, hold_q).await;
    assert_eq!(hold_out[0], 1); // registered == true
    assert_eq!(&hold_out[1..33], &[0u8; 32]); // balance == 0

    // Verify listIssuances pagination returns all 3 issuances cleanly!
    let mut list_q = fip4_selector("listIssuances(u64,u64)").to_vec();
    list_q.extend_from_slice(&0u64.to_le_bytes());
    list_q.extend_from_slice(&10u64.to_le_bytes());
    let list_out = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, pool_addr, t0 + 17_000, list_q).await;
    // ABI-encoded bytes: u16_le(len) || total(u64 LE) || count(u32 LE) || records...
    let inner = &list_out[2..];
    assert_eq!(u64::from_le_bytes(inner[0..8].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(inner[8..12].try_into().unwrap()), 3);
}

#[tokio::test]
async fn wave1_p2_5_host_pool4_isolation_and_dao_fip1967_vm_guard_and_delegate_block() {
    let chain_id = MAINNET_CHAIN_ID;
    let genesis_hash = sha3_256(b"fort:test:wave1:host-guards:v1");
    let dao_addr = dao_treasury_address_for_chain(chain_id);
    let reg_addr = fip103_sponsor_registry_address();
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, genesis_hash);

    // Minimal Forlica harness installed at `dao_addr` to test host P2-5 + FIP-1967 slot guards + delegate-call guard!
    const HARNESS_SRC: &str = r#"
pragma forlica ^0.9.0;
contract DaoHostHarness {
    function callReg(address reg, bytes memory pl, uint128 val) external returns (bytes memory) {
        return callContract(reg, pl, val);
    }
    function writeImpl(bytes32 v) external {
        sstore(FIP1967_IMPL_SLOT, v);
    }
    function writeTimelock(bytes32 v) external {
        sstore(FIP1967_TIMELOCK_SLOT, v);
    }
    function writeFrozen(bytes32 v) external {
        sstore(FIP1967_FROZEN_SLOT, v);
    }
    function writeAdmin(bytes32 v) external {
        sstore(FIP1967_ADMIN_SLOT, v);
    }
    function tryDelegate(address target) external returns (bytes memory) {
        return delegatecall(bytes32(target), "");
    }
}
"#;
    let hc = forc::compile_for(HARNESS_SRC, Some("DaoHostHarness"), forc::StorageTarget::Slots).unwrap();
    let prep = vm.prepare_contract_onchain(&hc.component_wasm).unwrap();

    let impl_v1 = Address(sha3_256(b"dao-impl-v1"));
    let impl_v2 = Address(sha3_256(b"dao-impl-v2"));
    let empty_addr = Address(sha3_256(b"no-code-addr"));
    let target_a = Address(sha3_256(b"dapp-a"));
    let target_b = Address(sha3_256(b"dapp-b"));
    let boot_sid = sha3_256(b"explicit-bootstrap-sponsor");

    let provider = Arc::new(MemoryStateProvider::new());
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(dao_addr, Account { balance: 100_000 * FORT, code_hash: Some(prep.code_hash), ..Default::default() });
    seed.custody_updates.insert(dao_addr, ContractCustodyState { custody_balance: 100_000 * FORT, reserved_total: 0, active_bucket_count: 0 });
    seed.accounts.insert(impl_v1, Account { balance: 0, code_hash: Some(prep.code_hash), ..Default::default() });
    seed.accounts.insert(impl_v2, Account { balance: 0, code_hash: Some(prep.code_hash), ..Default::default() });
    // Install a Block-0 bootstrap sponsor owned by dao_addr with target_contract = None
    seed.sponsor_updates.insert(
        boot_sid,
        SponsorBudget {
            sponsor_id: boot_sid,
            remaining_budget: 100 * FORT,
            max_fee_per_tx: FORT,
            max_spend_per_epoch: 10 * FORT,
            epoch_spent: 0,
        },
    );
    seed.sponsor_meta_updates.insert(
        boot_sid,
        Some(SponsorBudgetMeta {
            funder_contract: Some(dao_addr),
            last_funder_contract: None,
            admin_tag: None,
            target_contract: None,
            expires_at_ms: 2_000_000_000_000,
            pop_verified: true,
        }),
    );
    // Also place code on liquidity pool to test 8-contract delegate-call block
    let liq_addr = liquidity_pool_address_for_chain(chain_id);
    assert!(is_immutable_genesis_contract(&liq_addr));
    seed.accounts.insert(liq_addr, Account { balance: 0, code_hash: Some(prep.code_hash), ..Default::default() });
    provider.commit_batch(seed).unwrap();

    let call_reg = |pl: Vec<u8>, val: u128| {
        let mut out = fip4_selector("callReg(address,bytes,uint128)").to_vec();
        out.extend_from_slice(reg_addr.as_bytes());
        out.extend_from_slice(&encode_bytes(&pl));
        out.extend_from_slice(&val.to_le_bytes());
        out
    };

    let t0 = 1_800_000_000_000u64;
    let exp = t0 + 86_400_000;

    // 1. P2-5: Attempting to hijack the Block-0 bootstrap sponsor (`boot_sid`) for `target_a` via FORT103F MUST FAIL!
    let hijack_boot = encode_fip103_sponsor_fund_payload_v2(&boot_sid, FORT, 10 * FORT, Some(target_a), exp);
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 1, t0, None, call_reg(hijack_boot, 500 * FORT)).await.status.is_success(),
        "P2-5: DAO FORT103F must not hijack existing bootstrap sponsor_id"
    );

    // 2. P2-5: Attempting to reclaim unscoped bootstrap sponsor with third-party `target_a` MUST FAIL!
    let bad_rec_boot = encode_fip103_sponsor_reclaim_payload(&boot_sid, &target_a);
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 2, t0, None, call_reg(bad_rec_boot, 0)).await.status.is_success(),
        "P2-5: FORT103R on unscoped bootstrap sponsor must reject unrelated target_contract"
    );

    // 3. P2-5: Fresh grant sponsorship `sid1` for `target_a` succeeds; reusing `sid1` on V18 (active OR after reclaim!) MUST FAIL!
    let sid1 = sha3_256(b"dao-grant-1-sponsor");
    let f1 = encode_fip103_sponsor_fund_payload_v2(&sid1, FORT, 10 * FORT, Some(target_a), exp);
    assert!(
        exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 3, t0, None, call_reg(f1.clone(), 1_000 * FORT)).await.status.is_success(),
        "fresh DAO FORT103F must succeed"
    );
    // Active reuse for target_b MUST fail!
    let f1_b = encode_fip103_sponsor_fund_payload_v2(&sid1, FORT, 10 * FORT, Some(target_b), exp);
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 4, t0, None, call_reg(f1_b.clone(), 500 * FORT)).await.status.is_success());
    // Active reuse for same target_a MUST ALSO fail on V18 (unique DAO sponsor_id per grant)!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 5, t0, None, call_reg(f1.clone(), 500 * FORT)).await.status.is_success());

    // FORT103R with wrong target_b MUST fail; with originating target_a succeeds!
    let rec_wrong = encode_fip103_sponsor_reclaim_payload(&sid1, &target_b);
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 6, exp + 1, None, call_reg(rec_wrong, 0)).await.status.is_success());
    let rec_ok = encode_fip103_sponsor_reclaim_payload(&sid1, &target_a);
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 7, exp + 1, None, call_reg(rec_ok, 0)).await.status.is_success());

    // After reclaim, reusing previously-used `sid1` for target_b OR target_a MUST fail on V18!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 8, exp + 2, None, call_reg(f1_b, 500 * FORT)).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 9, exp + 2, None, call_reg(f1, 500 * FORT)).await.status.is_success());

    // 4. 8-contract `is_immutable_genesis_contract` delegate-call block!
    let mut del_liq = fip4_selector("tryDelegate(address)").to_vec();
    del_liq.extend_from_slice(liq_addr.as_bytes());
    assert!(
        !exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 10, t0, None, del_liq).await.status.is_success(),
        "delegate-call targeting immutable FortitudeLiquidityPool MUST revert"
    );

    // 5. Host/VM FIP-1967 canonical DAO proxy upgrade immutability guard!
    let w_impl = |a: [u8; 32]| {
        let mut p = fip4_selector("writeImpl(bytes32)").to_vec();
        p.extend_from_slice(&a);
        p
    };
    let w_tl = |a: [u8; 32]| {
        let mut p = fip4_selector("writeTimelock(bytes32)").to_vec();
        p.extend_from_slice(&a);
        p
    };
    let w_frz = |a: [u8; 32]| {
        let mut p = fip4_selector("writeFrozen(bytes32)").to_vec();
        p.extend_from_slice(&a);
        p
    };
    let w_adm = |a: [u8; 32]| {
        let mut p = fip4_selector("writeAdmin(bytes32)").to_vec();
        p.extend_from_slice(&a);
        p
    };

    // Reject code-less target, self, immutable genesis target on initial impl write!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 11, t0, None, w_impl(empty_addr.0)).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 12, t0, None, w_impl(dao_addr.0)).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 13, t0, None, w_impl(liq_addr.0)).await.status.is_success());

    // Initial write to valid deployed impl_v1 succeeds; admin slot write succeeds once then becomes immutable!
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 14, t0, None, w_impl(impl_v1.0)).await.status.is_success());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 15, t0, None, w_adm(dao_addr.0)).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 16, t0, None, w_adm([0x99; 32])).await.status.is_success());

    // Upgrade to impl_v2 WITHOUT matching FIP1967_TIMELOCK_SLOT MUST TRAP/FAIL!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 17, t0, None, w_impl(impl_v2.0)).await.status.is_success());
    // Queue impl_v2 in FIP1967_TIMELOCK_SLOT -> upgrade to impl_v2 SUCCEEDS!
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 18, t0, None, w_tl(impl_v2.0)).await.status.is_success());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 19, t0, None, w_impl(impl_v2.0)).await.status.is_success());
    assert_eq!(provider.get_storage(&dao_addr, &FIP1967_IMPLEMENTATION_SLOT).unwrap().as_deref(), Some(impl_v2.as_bytes().as_slice()));
    assert_eq!(provider.get_storage(&dao_addr, &FIP1967_ADMIN_SLOT).unwrap().as_deref(), Some(dao_addr.as_bytes().as_slice()));

    // Clearing impl to zero MUST fail!
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 20, t0, None, w_impl([0u8; 32])).await.status.is_success());

    // Freeze proxy -> unfreezing MUST fail & further upgrades MUST fail even with timelock set!
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 21, t0, None, w_frz(one)).await.status.is_success());
    assert_eq!(provider.get_storage(&dao_addr, &FIP1967_FROZEN_SLOT).unwrap().as_deref(), Some(one.as_slice()));
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 22, t0, None, w_frz([0u8; 32])).await.status.is_success());
    assert!(exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 23, t0, None, w_tl(impl_v1.0)).await.status.is_success());
    assert!(!exec_call(&provider, &vm, prep.code_hash, &prep.component_bytes, dao_addr, [1; 32], 24, t0, None, w_impl(impl_v1.0)).await.status.is_success());
    assert_eq!(provider.get_storage(&dao_addr, &FIP1967_TIMELOCK_SLOT).unwrap().as_deref(), Some(impl_v1.as_bytes().as_slice()));
}

#[tokio::test]
async fn wave1_high4_preflight_parity_and_supply_rpc_and_genesis_conservation() {
    const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
    const GRANTS_DAO_V095_WASM: &[u8] =
        include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");

    // 1. Verify exact FIP-101/FIP-119 40M conservation & vesting curve math
    assert_eq!(CAPS[0], 8_000_000 * FORT);
    assert_eq!(ROLE0_INITIAL_RELEASE_FORT, 350_000 * FORT);
    assert_eq!(LIQUIDITY_POOL_CAP, 500_000 * FORT);
    assert_eq!(ADVISORY_POOL_CAP, 500_000 * FORT);
    assert_eq!(INVESTOR_POOL_CAP, 1_000_000 * FORT);
    assert_eq!(GREXIE_POOLS_TOTAL_CAP, 2_000_000 * FORT);
    assert_eq!(GREXIE_GENESIS_EMITTED_FORT, 2_350_000 * FORT);
    assert_eq!(CAPS.iter().sum::<u128>() + GREXIE_POOLS_TOTAL_CAP, TOTAL_GENESIS_VESTING_FORT);
    assert_eq!(vested(0, 0, 0).unwrap(), 350_000 * FORT);
    assert_eq!(vested(0, 0, TERM_MS_10Y / 2).unwrap(), 4_175_000 * FORT);
    assert_eq!(vested(0, 0, TERM_MS_10Y).unwrap(), 8_000_000 * FORT);
    // Genesis immediate float = 350K Dev + 500K Liquidity + 3M DAO = 3.85M FORT!
    let genesis_float: u128 = (0u8..5).map(|r| vested(r, 0, 0).unwrap()).sum::<u128>() + LIQUIDITY_POOL_CAP;
    assert_eq!(genesis_float, 3_850_000 * FORT);

    // 2. Verify Protocol V18 128 KiB vs V17 64 KiB deploy cap
    let p17 = ProtocolParams::v17_090_hardened();
    let p18 = ProtocolParams::v18_095_hardened();
    assert_eq!(p17.max_deploy_code_bytes(), MAX_DEPLOY_CODE_BYTES_V17);
    assert_eq!(p18.max_deploy_code_bytes(), MAX_DEPLOY_CODE_BYTES_V18);
    assert_eq!(p18.protocol_version, PROTOCOL_VERSION_V18_095);

    // 3. Boot Mainnet 4134 & Maranaia 4314 V18 nodes, verify GET /supply reports all 3 Grexie pool custody balances!
    for chain_id in [MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID] {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = default_genesis_hash(chain_id);
        cfg.validator_key = kp.clone();
        cfg.trusted_validators = vec![kp.address()];
        cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

        let provider = Arc::new(MemoryStateProvider::new());
        let node = FortNode::new(
            cfg,
            provider.clone(),
            FortVm::with_v18_defaults().unwrap(),
        );
        let auth_tag = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
        let (dao_addr, _v_addrs, alloc_roots, final_roots) = node
            .install_monetary_policy_genesis_checked(
                1_800_000_000_000,
                VESTING_WASM,
                GRANTS_DAO_V095_WASM,
                auth_tag,
                None,
            )
            .await
            .unwrap();
        assert_ne!(alloc_roots.state_root, final_roots.state_root);

        // Verify FortitudeLiquidityPool pinned issuer matches expected tag on this chain
        let liq_addr = liquidity_pool_address_for_chain(chain_id);
        let liq_info = node
            .call_contract_readonly(liq_addr, [0u8; 32], fip4_selector("poolInfo()").to_vec())
            .await
            .unwrap();
        let expected_issuer_t40 = derive_tag40(
            default_liquidity_pool_admin_tag_for_chain(chain_id).unwrap(),
            chain_id,
            liq_addr,
        );
        assert_eq!(&liq_info[40..80], &expected_issuer_t40);
        assert_eq!(u128::from_le_bytes(liq_info[96..112].try_into().unwrap()), 500_000 * FORT);

        // Start RPC server and verify GET /supply exposes liquidity_pool_custody, advisory_pool_custody, investor_pool_custody!
        let rpc = start_rpc_server(
            node.clone(),
            "127.0.0.1:0".parse().unwrap(),
            RpcQueueConfig::default(),
        )
        .await
        .unwrap();
        let rpc_addr = rpc.local_addr();
        let resp_body = tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(rpc_addr).unwrap();
            use std::io::{Read, Write};
            stream
                .write_all(b"GET /supply HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).unwrap();
            buf.split("\r\n\r\n").nth(1).unwrap().to_string()
        })
        .await
        .unwrap();
        rpc.shutdown().await;
        let supply_json: serde_json::Value = serde_json::from_str(&resp_body).unwrap();
        assert_eq!(supply_json["invariants_ok"], true);
        assert_eq!(supply_json["liquidity_pool_custody"], (500_000 * FORT).to_string());
        assert_eq!(supply_json["advisory_pool_custody"], (500_000 * FORT).to_string());
        assert_eq!(supply_json["investor_pool_custody"], (1_000_000 * FORT).to_string());
        assert_eq!(supply_json["bug_bounty_custody"], (210_000 * FORT).to_string());
        assert_eq!(supply_json["pre_mainnet_bounty_custody"], (105_000 * FORT).to_string());
        assert_eq!(supply_json["post_mainnet_bounty_custody"], (105_000 * FORT).to_string());
        assert_eq!(
            supply_json["snapshot"]["total_contract_custody"],
            (2_700_000 * FORT).to_string()
        );
        assert_eq!(
            supply_json["snapshot"]["security_research_emitted"],
            (700_000 * FORT).to_string()
        );
        assert_eq!(
            supply_json["snapshot"]["grexie_treasury_emitted"],
            (2_350_000 * FORT).to_string()
        );
        assert_eq!(
            provider.get_custody_state(&advisory_pool_address_for_chain(chain_id)).unwrap().unwrap().custody_balance,
            ADVISORY_POOL_CAP
        );
        assert_eq!(
            provider.get_custody_state(&investor_pool_address_for_chain(chain_id)).unwrap().unwrap().custody_balance,
            INVESTOR_POOL_CAP
        );

        // Verify unconditional height == 0 genesis installation guard!
        {
            let mut h1_cfg = NodeConfig::devnet_default().unwrap();
            h1_cfg.chain_id = chain_id;
            h1_cfg.genesis_hash = default_genesis_hash(chain_id);
            h1_cfg.validator_key = kp.clone();
            h1_cfg.trusted_validators = vec![kp.address()];
            h1_cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();
            let h1_prov = Arc::new(MemoryStateProvider::new());
            let mut mb = StateWriteBatch::default();
            mb.meta = Some(fort_state::ChainMeta { height: 1, ..Default::default() });
            h1_prov.commit_batch(mb).unwrap();
            let h1_node = FortNode::new(h1_cfg, h1_prov, FortVm::with_v18_defaults().unwrap());
            assert!(
                h1_node
                    .install_monetary_policy_genesis(
                        1_800_000_000_000,
                        VESTING_WASM,
                        GRANTS_DAO_V095_WASM,
                        auth_tag,
                    )
                    .await
                    .is_err(),
                "install_monetary_policy_genesis MUST fail unconditionally when latest_height() > 0"
            );
        }

        // 4. [HIGH-4] Verify `preflight_attached_value_call` mirrors DAO-002 & MONETARY-002 & MONETARY-008!
        let reg_addr = fip103_sponsor_registry_address();
        let active_sid = sha3_256(b"active-dao-sponsor");
        let reclaimed_sid = sha3_256(b"reclaimed-dao-sponsor");
        let eoa_sid_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let eoa_sid = FeeSponsorAuth::derive_sponsor_id(&eoa_sid_kp.pubkey);
        let mut sbatch = StateWriteBatch::default();
        sbatch.sponsor_updates.insert(
            active_sid,
            SponsorBudget { sponsor_id: active_sid, remaining_budget: 100, max_fee_per_tx: 10, max_spend_per_epoch: 100, epoch_spent: 0 },
        );
        sbatch.sponsor_meta_updates.insert(
            active_sid,
            Some(SponsorBudgetMeta { funder_contract: Some(dao_addr), ..Default::default() }),
        );
        sbatch.sponsor_updates.insert(
            reclaimed_sid,
            SponsorBudget { sponsor_id: reclaimed_sid, remaining_budget: 0, max_fee_per_tx: 10, max_spend_per_epoch: 100, epoch_spent: 0 },
        );
        sbatch.sponsor_meta_updates.insert(
            reclaimed_sid,
            Some(SponsorBudgetMeta { funder_contract: None, last_funder_contract: Some(dao_addr), ..Default::default() }),
        );
        sbatch.sponsor_updates.insert(
            eoa_sid,
            SponsorBudget { sponsor_id: eoa_sid, remaining_budget: 100, max_fee_per_tx: 10, max_spend_per_epoch: 100, epoch_spent: 0 },
        );
        sbatch.sponsor_meta_updates.insert(
            eoa_sid,
            Some(SponsorBudgetMeta { admin_tag: Some([0xAA; 32]), pop_verified: true, ..Default::default() }),
        );
        provider.commit_batch(sbatch).unwrap();

        let mk_attached = |target: Address, caller_tag: [u8; 32], payload: Vec<u8>, val: u128| TxEnvelope {
            body: TxBody {
                chain_id,
                gas_limit: 500_000,
                gas_price: 10,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [0; 32],
                    nullifiers: vec![],
                    output_commitments: vec![],
                    encrypted_notes: vec![],
                    attached_value_commitment: [0; 32],
                    disclosed_value: Some(val),
                    has_mode_b_deposit: false,
                    fee: 0,
                    caller_tag,
                    target_contract: Some(target),
                    deploy_salt: None,
                    payload,
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof { version: 3, stark_proof: vec![] }),
        };

        // DAO-002: top-level FORT103F into active contract-funded sponsor MUST fail preflight!
        let pl_dao002 = encode_fip103_sponsor_fund_payload_v2(&active_sid, 10, 100, None, 0);
        let err_dao002 = node
            .preflight_attached_value_call(&mk_attached(reg_addr, [0xBB; 32], pl_dao002, 50))
            .await
            .unwrap_err()
            .to_string();
        assert!(err_dao002.contains("DAO-002"), "expected DAO-002 preflight rejection, got: {err_dao002}");

        // MONETARY-002: un-PoPed EOA takeover of reclaimed contract-funded slot MUST fail preflight!
        let pl_mon002 = encode_fip103_sponsor_fund_payload_v2(&reclaimed_sid, 10, 100, None, 0);
        let err_mon002 = node
            .preflight_attached_value_call(&mk_attached(reg_addr, [0xBB; 32], pl_mon002, 50))
            .await
            .unwrap_err()
            .to_string();
        assert!(err_mon002.contains("MONETARY-002"), "expected MONETARY-002 preflight rejection, got: {err_mon002}");

        // MONETARY-008: non-admin cap change MUST fail preflight; admin cap change WITHOUT PoP MUST fail preflight!
        let pl_mon008 = encode_fip103_sponsor_fund_payload_v2(&eoa_sid, 20, 200, None, 0);
        let err_non_adm = node
            .preflight_attached_value_call(&mk_attached(reg_addr, [0xBB; 32], pl_mon008.clone(), 50))
            .await
            .unwrap_err()
            .to_string();
        assert!(err_non_adm.contains("MONETARY-008"), "got: {err_non_adm}");
        let err_no_pop = node
            .preflight_attached_value_call(&mk_attached(reg_addr, [0xAA; 32], pl_mon008, 50))
            .await
            .unwrap_err()
            .to_string();
        assert!(err_no_pop.contains("MONETARY-008"), "got: {err_no_pop}");

        // Same-cap top-up on EOA sponsor SUCCEEDS preflight!
        let pl_ok_topup = encode_fip103_sponsor_fund_payload_v2(&eoa_sid, 10, 100, None, 0);
        node.preflight_attached_value_call(&mk_attached(reg_addr, [0xBB; 32], pl_ok_topup, 50))
            .await
            .expect("same-cap EOA top-up must pass preflight");

        // Positive attached value targeting immutable FIP-101 vesting contract MUST fail preflight!
        let v0 = fort_state::treasury::vesting_contract_address_for_chain(chain_id, 0);
        assert!(
            node.preflight_attached_value_call(&mk_attached(v0, [0xBB; 32], vec![0x21, 0xad, 0x03, 0x09], 100))
                .await
                .is_err()
        );
    }
}
