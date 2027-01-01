//! Comprehensive FIP-101 / FIP-115 integration suite for `contracts/GrexieVestingPool.for`:
//! - Advisory Pool (`5%` of Grexie = `500,000 FORT`): 4-year linear vesting, 30-day cliff on
//!   Mainnet (`4134`) / 0-day cliff on Maranaia (`4314`), `revocable = true` (already-vested
//!   FORT permanently preserved; strictly unvested FORT returned to pool).
//! - Investor Pool (`10%` of Grexie = `1,000,000 FORT`): 180-day linear vesting, 30-day cliff on
//!   Mainnet (`4134`) / 0-day cliff on Maranaia (`4314`), `revocable = false` (strictly
//!   irrevocable once added; `removeBeneficiary` always reverts).
//! - Batch spreadsheet import (`addBeneficiariesBatch`), direct `addByTag`, paginated `listGrants`,
//!   `fort_signMessage` ML-DSA-65 PoP (`bindAndClaimVested`), and confidential `custody.emitSealedOutput`
//!   note decryption.

use fort_crypto::{
    derive_tag40, fip4_selector, sha3_256, Address, EncryptedNote, PqKeypair, ShieldedWallet,
    SigAlg, INIT_SELECTOR, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    vesting::{ADVISORY_POOL_CAP, FORT, INVESTOR_POOL_CAP, POOL_CLIFF_MS_30D, TERM_MS_180D, TERM_MS_4Y},
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot,
    StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

const DAY_MS: u64 = 86_400_000;
const REG_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
const REG_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");

async fn deploy_test_registry_for_pools(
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
    assert!(exec_pool(provider, vm, prep_i.code_hash, &prep_i.component_bytes, reg_impl, reg_op, 0, t0, lock_pl).await.status.is_success());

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
    assert!(exec_pool(provider, vm, prep_p.code_hash, &prep_p.component_bytes, reg_addr, reg_op, 0, t0, ctor).await.status.is_success());

    let mut bind = fip4_selector("initWithGenesis(bytes32)").to_vec();
    bind.extend_from_slice(&genesis_hash);
    assert!(exec_pool(provider, vm, prep_p.code_hash, &prep_p.component_bytes, reg_addr, reg_op, 0, t0, bind).await.status.is_success());
    reg_addr
}

fn compile_pool() -> Vec<u8> {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/GrexieVestingPool.for"
    ))
    .expect("read GrexieVestingPool.for");
    let out = forc::compile_for(&src, None, forc::StorageTarget::Slots)
        .expect("compile GrexieVestingPool.for");
    assert!(
        out.component_wasm.len() <= 65_536,
        "GrexieVestingPool.wasm {} exceeds 64 KiB cap",
        out.component_wasm.len()
    );
    out.component_wasm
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

fn seal_fip118_envelope(wallet: &ShieldedWallet, amount: u128, memo: &[u8]) -> (fort_crypto::ShieldedNote, Vec<u8>) {
    let (note, enc) = EncryptedNote::seal(
        &wallet.payment_address(),
        amount,
        NATIVE_FORT_ASSET_ID,
        memo,
    )
    .expect("seal FIP-118 ML-KEM-1024 envelope");
    // FIP-115 / FIP-118 1,813-byte wire layout:
    // stealth_pk_hash(32) || blinding(32) || kem_alg(1 = 0x02) || kem_ct(1568) || ephemeral_tag(16) || mac(32) || ciphertext(132)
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

fn sign_honeypot_bind_pop(
    kp: &PqKeypair,
    chain_id: u64,
    genesis_hash: [u8; 32],
    pool_addr: Address,
    caller_tag: [u8; 32],
    beneficiary_addr: Address,
) -> Vec<u8> {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:pool:bind:v1:");
    pre.extend_from_slice(&chain_id.to_le_bytes());
    pre.extend_from_slice(&genesis_hash);
    pre.extend_from_slice(pool_addr.as_bytes());
    pre.extend_from_slice(&caller_tag);
    pre.extend_from_slice(beneficiary_addr.as_bytes());
    let dg = sha3_256(&pre);
    let mut full_msg = Vec::new();
    full_msg.extend_from_slice(b"fort:msg:v1:fort:pool:bind:v1:");
    full_msg.extend_from_slice(hex::encode(dg).as_bytes());
    kp.sign(&full_msg).expect("ML-DSA-65 sign")
}

async fn exec_pool(
    provider: &Arc<MemoryStateProvider>,
    vm: &FortVm,
    code_hash: [u8; 32],
    component: &[u8],
    contract: Address,
    caller: [u8; 32],
    height: u64,
    ts_ms: u64,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let res = vm
        .execute_contract(
            code_hash,
            component,
            ChainCallContext {
                block_height: height,
                block_timestamp: ts_ms,
                tx_hash: sha3_256(&[&height.to_le_bytes()[..], &ts_ms.to_le_bytes()[..], &caller[..]].concat()),
                caller_tag: caller,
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
            4_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            0,
        )
        .await
        .expect("view execute");
    match res.status {
        VmStatus::Success(out) => out,
        other => panic!("view failed: {other:?}"),
    }
}

fn read_u128_le(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[0..16].try_into().unwrap())
}
fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap())
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedListedGrant {
    id: u64,
    id_kind: u8,
    beneficiary_id: [u8; 32],
    allocation: u128,
    claimed: u128,
    vested_now: u128,
    claimable_now: u128,
    start_ms: u64,
    removed_at_ms: u64,
    frozen_vested: u128,
    removed: bool,
    label: String,
}

fn decode_list_grants_return(raw: &[u8]) -> (u64, Vec<ParsedListedGrant>) {
    let bytes_len = u16::from_le_bytes(raw[0..2].try_into().unwrap()) as usize;
    let data = &raw[2..2 + bytes_len];
    let total = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let id = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let id_kind = data[pos];
        pos += 1;
        let mut beneficiary_id = [0u8; 32];
        beneficiary_id.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        let allocation = u128::from_le_bytes(data[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let claimed = u128::from_le_bytes(data[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let vested_now = u128::from_le_bytes(data[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let claimable_now = u128::from_le_bytes(data[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let start_ms = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let removed_at_ms = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let frozen_vested = u128::from_le_bytes(data[pos..pos + 16].try_into().unwrap());
        pos += 16;
        let removed = data[pos] != 0;
        pos += 1;
        let lbl_len = data[pos] as usize;
        pos += 1;
        let label = String::from_utf8(data[pos..pos + lbl_len].to_vec()).unwrap();
        pos += lbl_len;
        out.push(ParsedListedGrant {
            id,
            id_kind,
            beneficiary_id,
            allocation,
            claimed,
            vested_now,
            claimable_now,
            start_ms,
            removed_at_ms,
            frozen_vested,
            removed,
            label,
        });
    }
    assert_eq!(pos, data.len(), "trailing bytes in listGrants");
    (total, out)
}

#[tokio::test]
async fn grexie_advisory_and_investor_pools_full_lifecycle() {
    let wasm = compile_pool();
    let chain_id = 4134u64;
    let genesis_hash = sha3_256(b"fortitude:mainnet:v094:test");
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, genesis_hash);
    let prep = vm.prepare_contract_onchain(&wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());

    let adv_addr = fort_state::treasury::advisory_pool_address_for_chain(chain_id);
    let inv_addr = fort_state::treasury::investor_pool_address_for_chain(chain_id);
    let admin = [0xAAu8; 32];
    let rando = [0xBBu8; 32];

    // Prefund both pools at Block 0 in isolated host-owned FIP-115 custody.
    let mut seed = StateWriteBatch::default();
    seed.code.insert(prep.code_hash, prep.component_bytes.clone());
    for (addr, cap) in [(adv_addr, ADVISORY_POOL_CAP), (inv_addr, INVESTOR_POOL_CAP)] {
        seed.accounts.insert(
            addr,
            Account {
                balance: cap,
                code_hash: Some(prep.code_hash),
                ..Default::default()
            },
        );
        seed.custody_updates.insert(
            addr,
            ContractCustodyState {
                custody_balance: cap,
                reserved_total: 0,
                active_bucket_count: 0,
            },
        );
    }
    provider.commit_batch(seed).unwrap();

    let t0 = 1_800_000_000_000u64;
    let reg_addr = deploy_test_registry_for_pools(
        &provider,
        &vm,
        chain_id,
        genesis_hash,
        &[(adv_addr, admin), (inv_addr, admin)],
        t0,
    )
    .await;

    // 1. Initialize Advisory Pool (500K, 30d cliff, 4y term, revocable=true) & Investor Pool (1M, 30d cliff, 180d term, revocable=false).
    for (addr, cap, cliff, term, revocable) in [
        (adv_addr, ADVISORY_POOL_CAP, POOL_CLIFF_MS_30D, TERM_MS_4Y, true),
        (inv_addr, INVESTOR_POOL_CAP, POOL_CLIFF_MS_30D, TERM_MS_180D, false),
    ] {
        let mut ctor = INIT_SELECTOR.to_vec();
        ctor.extend_from_slice(&chain_id.to_le_bytes());
        ctor.extend_from_slice(reg_addr.as_bytes());
        ctor.extend_from_slice(&cap.to_le_bytes());
        ctor.extend_from_slice(&cliff.to_le_bytes());
        ctor.extend_from_slice(&term.to_le_bytes());
        ctor.push(u8::from(revocable));
        let r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, addr, admin, 0, t0, ctor).await;
        assert!(r.status.is_success(), "pool init failed: {:?}", r.status);

        let mut bind = fip4_selector("initWithGenesis(bytes32)").to_vec();
        bind.extend_from_slice(&genesis_hash);
        let r2 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, addr, admin, 0, t0, bind).await;
        assert!(r2.status.is_success(), "initWithGenesis failed: {:?}", r2.status);
    }

    // Verify legacy transferAdmin & acceptAdmin are permanently disabled (authority managed only in GrexieAuthorityRegistry)!
    let mut ta = fip4_selector("transferAdmin(tag40)").to_vec();
    ta.extend_from_slice(&derive_tag40(rando, chain_id, adv_addr));
    assert!(
        !exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 0, t0, ta).await.status.is_success(),
        "transferAdmin MUST revert pointing to GrexieAuthorityRegistry"
    );
    assert!(
        !exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 0, t0, fip4_selector("acceptAdmin()").to_vec()).await.status.is_success(),
        "acceptAdmin MUST revert pointing to GrexieAuthorityRegistry"
    );

    // 2. Advisory Pool: batch import 3 advisors (2 by tag40, 1 by fort1 ML-DSA-65 address) in ONE transaction!
    let adv1_wallet = ShieldedWallet::generate().unwrap();
    let adv1_tag = adv1_wallet.derive_caller_tag(&adv_addr, None);
    let adv1_tag40 = derive_tag40(adv1_tag, chain_id, adv_addr);

    let adv2_wallet = ShieldedWallet::generate().unwrap();
    let adv2_tag = adv2_wallet.derive_caller_tag(&adv_addr, None);
    let adv2_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let adv2_addr = adv2_kp.address();

    let adv3_tag = [0x33u8; 32];
    let adv3_tag40 = derive_tag40(adv3_tag, chain_id, adv_addr);

    // Cross-pool anti-misallocation check: an Investor Pool tag40 MUST revert in Advisory Pool addByTag AND batch!
    let wrong_pool_tag40 = derive_tag40(adv1_tag, chain_id, inv_addr);
    let mut wrong_tag_pl = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    wrong_tag_pl.extend_from_slice(&wrong_pool_tag40);
    wrong_tag_pl.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    wrong_tag_pl.extend_from_slice(&encode_string("Wrong Pool Tag"));
    let wrong_tag_r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 1, t0, wrong_tag_pl).await;
    assert!(
        !wrong_tag_r.status.is_success(),
        "tag40 scoped to Investor Pool MUST revert at Solid VM ABI entry on Advisory Pool"
    );

    let mut bad_batch_packed = Vec::new();
    bad_batch_packed.push(1u8);
    bad_batch_packed.extend_from_slice(&wrong_pool_tag40);
    bad_batch_packed.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    bad_batch_packed.push(3u8);
    bad_batch_packed.extend_from_slice(b"bad");
    let mut bad_batch_pl = fip4_selector("addBeneficiariesBatch(bytes)").to_vec();
    bad_batch_pl.extend_from_slice(&encode_bytes(&bad_batch_packed));
    let bad_batch_r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 1, t0, bad_batch_pl).await;
    assert!(
        !bad_batch_r.status.is_success(),
        "batch import containing wrong-pool tag40 MUST revert atomically"
    );

    let mut packed = Vec::new();
    for (kind, id_bytes, alloc, lbl) in [
        (1u8, adv1_tag40.as_slice(), 100_000 * FORT, "Alice (Tag)"),
        (0u8, adv2_addr.as_bytes().as_slice(), 200_000 * FORT, "Bob (Fort1)"),
        (1u8, adv3_tag40.as_slice(), 150_000 * FORT, "Carol (Pre-cliff remove)"),
    ] {
        packed.push(kind);
        packed.extend_from_slice(id_bytes);
        packed.extend_from_slice(&alloc.to_le_bytes());
        packed.push(lbl.len() as u8);
        packed.extend_from_slice(lbl.as_bytes());
    }
    let mut batch_pl = fip4_selector("addBeneficiariesBatch(bytes)").to_vec();
    batch_pl.extend_from_slice(&encode_bytes(&packed));

    // Non-admin batch add MUST revert!
    let bad_r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, rando, 1, t0, batch_pl.clone()).await;
    assert!(!bad_r.status.is_success(), "non-admin batch add must revert");

    let ok_r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 1, t0, batch_pl).await;
    assert!(ok_r.status.is_success(), "admin batch add failed: {:?}", ok_r.status);
    let VmStatus::Success(out_added) = ok_r.status else { unreachable!() };
    assert_eq!(read_u64_le(&out_added), 3);

    // Over-allocating beyond 500,000 FORT (currently 450K allocated, adding 50,001 FORT) MUST revert!
    let mut over_pl = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    over_pl.extend_from_slice(&derive_tag40([0x44u8; 32], chain_id, adv_addr));
    over_pl.extend_from_slice(&(50_001 * FORT).to_le_bytes());
    over_pl.extend_from_slice(&encode_string("Overflow"));
    let over_r = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 2, t0, over_pl).await;
    assert!(!over_r.status.is_success(), "over-allocation beyond 500K cap must revert");

    // 3. Verify 30-day cliff on Mainnet: 0 vested at Day 29.999, exact 30/1460 unlocked at Day 30!
    let q_vest = |id: u64| {
        let mut p = fip4_selector("vestedOf(u64)").to_vec();
        p.extend_from_slice(&id.to_le_bytes());
        p
    };
    let v_pre = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, t0 + POOL_CLIFF_MS_30D - 1, q_vest(1)).await;
    assert_eq!(read_u128_le(&v_pre), 0, "0% vested before 30-day cliff");

    let v_cliff = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, t0 + POOL_CLIFF_MS_30D, q_vest(1)).await;
    assert_eq!(
        read_u128_le(&v_cliff),
        (100_000 * FORT * u128::from(POOL_CLIFF_MS_30D)) / u128::from(TERM_MS_4Y),
        "exact 30/1460 unlocked at Day 30 cliff"
    );

    // 4. Remove Carol (grant 3) BEFORE 30-day cliff -> 0 vested, full 150K returned to unallocated pool!
    let mut rem3 = fip4_selector("removeBeneficiary(u64)").to_vec();
    rem3.extend_from_slice(&3u64.to_le_bytes());
    let r_rem3 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 3, t0 + 15 * DAY_MS, rem3).await;
    assert!(r_rem3.status.is_success());
    let VmStatus::Success(out_rem3) = r_rem3.status else { unreachable!() };
    assert_eq!(read_u128_le(&out_rem3), 150_000 * FORT);

    // Verify Carol's vested stays 0 forever even after 4 years!
    let v_carol_4y = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, t0 + TERM_MS_4Y, q_vest(3)).await;
    assert_eq!(read_u128_le(&v_carol_4y), 0);

    // 5. At Year 1 (365 days), remove Alice (grant 1, 100K):
    //    - 25,000 FORT already vested is PERMANENTLY frozen for Alice
    //    - 75,000 FORT unvested returns immediately to the pool for reallocation!
    let t_1y = t0 + 365 * DAY_MS;
    let mut rem1 = fip4_selector("removeBeneficiary(u64)").to_vec();
    rem1.extend_from_slice(&1u64.to_le_bytes());
    let r_rem1 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 4, t_1y, rem1.clone()).await;
    assert!(r_rem1.status.is_success());
    let VmStatus::Success(out_rem1) = r_rem1.status else { unreachable!() };
    assert_eq!(read_u128_le(&out_rem1), 75_000 * FORT);

    // Double removal MUST revert!
    let r_rem1_dup = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 5, t_1y + DAY_MS, rem1).await;
    assert!(!r_rem1_dup.status.is_success());

    // Even at Year 3, Alice's vested stays frozen at 25,000 FORT AND Alice withdraws her full 25,000 FORT confidentially!
    let t_3y = t0 + 3 * 365 * DAY_MS;
    let (note_a, env_a) = seal_fip118_envelope(&adv1_wallet, 25_000 * FORT, b"advisory:alice");
    let mut claim1 = fip4_selector("claimVested(u64,uint128,bytes)").to_vec();
    claim1.extend_from_slice(&1u64.to_le_bytes());
    claim1.extend_from_slice(&(25_000 * FORT).to_le_bytes());
    claim1.extend_from_slice(&encode_bytes(&env_a));
    // Wrong caller MUST revert!
    assert!(!exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, rando, 6, t_3y, claim1.clone()).await.status.is_success());
    let r_c1 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, adv1_tag, 6, t_3y, claim1).await;
    assert!(r_c1.status.is_success(), "removed advisor MUST still claim vested balance: {:?}", r_c1.status);
    let notes = provider.list_notes(0, 10).unwrap();
    assert_eq!(notes.len(), 1);
    let opened_a = adv1_wallet.try_open_note(&notes[0].commitment, &notes[0].encrypted_note).expect("Alice decrypts sealed payout");
    assert_eq!(opened_a.value, 25_000 * FORT);
    assert_eq!(opened_a.commitment(), note_a.commitment());

    // 6. Bob (grant 2, 200K, idKind=0 fort1 address) atomically binds via Honeypot ML-DSA-65 `fort_signMessage`
    //    AND claims 100,000 FORT at Year 2 (50% vested = 100K) in ONE `bindAndClaimVested` tx!
    let t_2y = t0 + 2 * 365 * DAY_MS;
    let (_, env_b) = seal_fip118_envelope(&adv2_wallet, 100_000 * FORT, b"advisory:bob");
    let sig_b = sign_honeypot_bind_pop(&adv2_kp, chain_id, genesis_hash, adv_addr, adv2_tag, adv2_addr);

    // Tampered signature / wrong caller tag MUST revert!
    let bad_sig = sign_honeypot_bind_pop(&adv2_kp, chain_id, genesis_hash, adv_addr, rando, adv2_addr);
    let mut bad_bind_claim = fip4_selector("bindAndClaimVested(u64,bytes,bytes,uint128,bytes)").to_vec();
    bad_bind_claim.extend_from_slice(&2u64.to_le_bytes());
    bad_bind_claim.extend_from_slice(&encode_bytes(&adv2_kp.pubkey));
    bad_bind_claim.extend_from_slice(&encode_bytes(&bad_sig));
    bad_bind_claim.extend_from_slice(&(100_000 * FORT).to_le_bytes());
    bad_bind_claim.extend_from_slice(&encode_bytes(&env_b));
    assert!(!exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, adv2_tag, 7, t_2y, bad_bind_claim).await.status.is_success());

    let mut bind_claim = fip4_selector("bindAndClaimVested(u64,bytes,bytes,uint128,bytes)").to_vec();
    bind_claim.extend_from_slice(&2u64.to_le_bytes());
    bind_claim.extend_from_slice(&encode_bytes(&adv2_kp.pubkey));
    bind_claim.extend_from_slice(&encode_bytes(&sig_b));
    bind_claim.extend_from_slice(&(100_000 * FORT).to_le_bytes());
    bind_claim.extend_from_slice(&encode_bytes(&env_b));
    let r_b = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, adv2_tag, 7, t_2y, bind_claim).await;
    assert!(r_b.status.is_success(), "Bob bindAndClaimVested failed: {:?}", r_b.status);

    // Subsequent claim by Bob at Year 4 uses plain `claimVested` (already bound, no ML-DSA sig needed)!
    let (_, env_b2) = seal_fip118_envelope(&adv2_wallet, 100_000 * FORT, b"advisory:bob2");
    let mut claim2 = fip4_selector("claimVested(u64,uint128,bytes)").to_vec();
    claim2.extend_from_slice(&2u64.to_le_bytes());
    claim2.extend_from_slice(&(100_000 * FORT).to_le_bytes());
    claim2.extend_from_slice(&encode_bytes(&env_b2));
    let r_b2 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, adv2_tag, 8, t0 + TERM_MS_4Y, claim2).await;
    assert!(r_b2.status.is_success(), "Bob second claim failed: {:?}", r_b2.status);

    // 7. Verify paginated `listGrants(offset, limit)` returns exact records across pages!
    let mut page1_pl = fip4_selector("listGrants(u64,u64)").to_vec();
    page1_pl.extend_from_slice(&0u64.to_le_bytes());
    page1_pl.extend_from_slice(&2u64.to_le_bytes());
    let raw_p1 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, t0 + TERM_MS_4Y, page1_pl).await;
    let (tot1, rows1) = decode_list_grants_return(&raw_p1);
    assert_eq!(tot1, 3);
    assert_eq!(rows1.len(), 2);
    assert_eq!(rows1[0].id, 1);
    assert_eq!(rows1[0].label, "Alice (Tag)");
    assert!(rows1[0].removed);
    assert_eq!(rows1[0].frozen_vested, 25_000 * FORT);
    assert_eq!(rows1[0].claimed, 25_000 * FORT);
    assert_eq!(rows1[1].id, 2);
    assert_eq!(rows1[1].label, "Bob (Fort1)");
    assert!(!rows1[1].removed);
    assert_eq!(rows1[1].claimed, 200_000 * FORT);

    let mut page2_pl = fip4_selector("listGrants(u64,u64)").to_vec();
    page2_pl.extend_from_slice(&2u64.to_le_bytes());
    page2_pl.extend_from_slice(&50u64.to_le_bytes());
    let raw_p2 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, t0 + TERM_MS_4Y, page2_pl).await;
    let (tot2, rows2) = decode_list_grants_return(&raw_p2);
    assert_eq!(tot2, 3);
    assert_eq!(rows2.len(), 1);
    assert_eq!(rows2[0].id, 3);
    assert_eq!(rows2[0].label, "Carol (Pre-cliff remove)");
    assert!(rows2[0].removed && rows2[0].frozen_vested == 0);

    // Reallocate returned unvested funds (225K returned + 50K original = 275K free): adding 275K succeeds!
    let mut realloc_pl = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    realloc_pl.extend_from_slice(&derive_tag40([0x55u8; 32], chain_id, adv_addr));
    realloc_pl.extend_from_slice(&(275_000 * FORT).to_le_bytes());
    realloc_pl.extend_from_slice(&encode_string("Dave (Reallocated)"));
    let r_re = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, adv_addr, admin, 9, t0 + TERM_MS_4Y, realloc_pl).await;
    assert!(r_re.status.is_success(), "reallocation of returned unvested funds must succeed");

    // 8. Investor Pool (`1,000,000 FORT`, 180d linear, 30d cliff, STRICTLY IRREVOCABLE)
    //    AND independent multi-round increases: 400K at T0 (Round 0) + 200K at T1 = T0 + 90d (Round 1)!
    let inv1_wallet = ShieldedWallet::generate().unwrap();
    let inv1_tag = inv1_wallet.derive_caller_tag(&inv_addr, None);
    let inv1_tag40 = derive_tag40(inv1_tag, chain_id, inv_addr);
    let mut add_inv0 = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    add_inv0.extend_from_slice(&inv1_tag40);
    add_inv0.extend_from_slice(&(400_000 * FORT).to_le_bytes());
    add_inv0.extend_from_slice(&encode_string("Seed Investor A (Round 0)"));
    let r_inv0 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, admin, 10, t0, add_inv0).await;
    assert!(r_inv0.status.is_success());

    // Admin CANNOT remove an investor even 1 second after adding (before cliff)!
    let mut rem_inv = fip4_selector("removeBeneficiary(u64)").to_vec();
    rem_inv.extend_from_slice(&1u64.to_le_bytes());
    let r_rem_inv = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, admin, 11, t0 + 1_000, rem_inv).await;
    assert!(
        !r_rem_inv.status.is_success(),
        "Investor Pool MUST reject removeBeneficiary unconditionally!"
    );

    // Round 0 cliff & vesting check: Day 29.999 -> 0; Day 30 -> 400K * 30/180; Day 90 (T1) -> 200K!
    let iv_pre = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t0 + POOL_CLIFF_MS_30D - 1, q_vest(1)).await;
    assert_eq!(read_u128_le(&iv_pre), 0);
    let iv_30 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t0 + POOL_CLIFF_MS_30D, q_vest(1)).await;
    assert_eq!(read_u128_le(&iv_30), (400_000 * FORT) / 6);

    // Increase Investor A's allocation by +200K at T1 = T0 + 90d (Round 1 starts its own 180d/30d-cliff clock at T1!)
    let t1 = t0 + 90 * DAY_MS;
    let mut add_inv1 = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    add_inv1.extend_from_slice(&inv1_tag40);
    add_inv1.extend_from_slice(&(200_000 * FORT).to_le_bytes());
    add_inv1.extend_from_slice(&encode_string("Seed Investor A (Round 1)"));
    let r_inv1 = exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, admin, 12, t1, add_inv1).await;
    assert!(r_inv1.status.is_success());

    // Confirm beneficiaryGrantCount == 2 for inv1_tag!
    let mut q_cnt = fip4_selector("beneficiaryGrantCount(u8,bytes32)").to_vec();
    q_cnt.push(1);
    q_cnt.extend_from_slice(&inv1_tag);
    let cnt_out = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t1, q_cnt).await;
    assert_eq!(read_u64_le(&cnt_out), 2);

    // At T1 + 15d (Day 105 from T0, Day 15 from T1): Round 0 = 400K * 105/180, Round 1 = 0 (pre-cliff)!
    let t1_15 = t1 + 15 * DAY_MS;
    let r0_at_105 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t1_15, q_vest(1)).await;
    let r1_at_15 = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t1_15, q_vest(2)).await;
    assert_eq!(read_u128_le(&r0_at_105), (400_000 * FORT * 105) / 180);
    assert_eq!(read_u128_le(&r1_at_15), 0, "Round 1 must stay 0 before its own 30d cliff from T1");

    // At T0 + 180d (Day 90 from T1): Round 0 = 100% (400K), Round 1 = 50% (100K)!
    let t0_180 = t0 + TERM_MS_180D;
    let r0_full = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t0_180, q_vest(1)).await;
    let r1_half = call_view(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, t0_180, q_vest(2)).await;
    assert_eq!(read_u128_le(&r0_full), 400_000 * FORT);
    assert_eq!(read_u128_le(&r1_half), 100_000 * FORT);

    // At T1 + 180d: BOTH tranches are 100% vested (400K + 200K = 600K)! Investor claims both -> custody drops to 400K!
    let t1_180 = t1 + TERM_MS_180D;
    let (_, env_i0) = seal_fip118_envelope(&inv1_wallet, 400_000 * FORT, b"investor:r0");
    let mut claim_i0 = fip4_selector("claimVested(u64,uint128,bytes)").to_vec();
    claim_i0.extend_from_slice(&1u64.to_le_bytes());
    claim_i0.extend_from_slice(&(400_000 * FORT).to_le_bytes());
    claim_i0.extend_from_slice(&encode_bytes(&env_i0));
    assert!(exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, inv1_tag, 13, t1_180, claim_i0).await.status.is_success());

    let (_, env_i1) = seal_fip118_envelope(&inv1_wallet, 200_000 * FORT, b"investor:r1");
    let mut claim_i1 = fip4_selector("claimVested(u64,uint128,bytes)").to_vec();
    claim_i1.extend_from_slice(&2u64.to_le_bytes());
    claim_i1.extend_from_slice(&(200_000 * FORT).to_le_bytes());
    claim_i1.extend_from_slice(&encode_bytes(&env_i1));
    assert!(exec_pool(&provider, &vm, prep.code_hash, &prep.component_bytes, inv_addr, inv1_tag, 14, t1_180, claim_i1).await.status.is_success());
    assert_eq!(
        provider.get_custody_state(&inv_addr).unwrap().unwrap().custody_balance,
        400_000 * FORT
    );

    // 9. Verify Maranaia (Chain 4314) 0-day cliff unlocks immediately on Day 1 AND rejects Mainnet 4134 tag40!
    let mar_vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(4314, genesis_hash);
    let mar_addr = fort_state::treasury::advisory_pool_address_for_chain(4314);
    let mar_reg = deploy_test_registry_for_pools(
        &provider,
        &mar_vm,
        4314,
        genesis_hash,
        &[(mar_addr, admin)],
        t0,
    )
    .await;
    let mut m_seed = StateWriteBatch::default();
    m_seed.accounts.insert(mar_addr, Account { balance: ADVISORY_POOL_CAP, code_hash: Some(prep.code_hash), ..Default::default() });
    m_seed.custody_updates.insert(mar_addr, ContractCustodyState { custody_balance: ADVISORY_POOL_CAP, reserved_total: 0, active_bucket_count: 0 });
    provider.commit_batch(m_seed).unwrap();
    let mut m_ctor = INIT_SELECTOR.to_vec();
    m_ctor.extend_from_slice(&4314u64.to_le_bytes());
    m_ctor.extend_from_slice(mar_reg.as_bytes());
    m_ctor.extend_from_slice(&ADVISORY_POOL_CAP.to_le_bytes());
    m_ctor.extend_from_slice(&0u64.to_le_bytes()); // Maranaia 0-day cliff!
    m_ctor.extend_from_slice(&TERM_MS_4Y.to_le_bytes());
    m_ctor.push(1);
    assert!(exec_pool(&provider, &mar_vm, prep.code_hash, &prep.component_bytes, mar_addr, admin, 0, t0, m_ctor).await.status.is_success());
    let mut m_bind = fip4_selector("initWithGenesis(bytes32)").to_vec();
    m_bind.extend_from_slice(&genesis_hash);
    assert!(exec_pool(&provider, &mar_vm, prep.code_hash, &prep.component_bytes, mar_addr, admin, 0, t0, m_bind).await.status.is_success());
    // Wrong chain_id (4134 instead of 4314) MUST revert!
    let mut bad_chain_add = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    bad_chain_add.extend_from_slice(&derive_tag40([0x77u8; 32], 4134, mar_addr));
    bad_chain_add.extend_from_slice(&(100_000 * FORT).to_le_bytes());
    bad_chain_add.extend_from_slice(&encode_string("Wrong Chain"));
    assert!(!exec_pool(&provider, &mar_vm, prep.code_hash, &prep.component_bytes, mar_addr, admin, 1, t0, bad_chain_add).await.status.is_success());
    let mut m_add = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    m_add.extend_from_slice(&derive_tag40([0x77u8; 32], 4314, mar_addr));
    m_add.extend_from_slice(&(100_000 * FORT).to_le_bytes());
    m_add.extend_from_slice(&encode_string("Maranaia Day-1 Tester"));
    assert!(exec_pool(&provider, &mar_vm, prep.code_hash, &prep.component_bytes, mar_addr, admin, 1, t0, m_add).await.status.is_success());
    let mv_1h = call_view(&provider, &mar_vm, prep.code_hash, &prep.component_bytes, mar_addr, t0 + 3_600_000, q_vest(1)).await;
    assert!(read_u128_le(&mv_1h) > 0, "Maranaia 0-day cliff must accrue immediately from hour 1");
}
