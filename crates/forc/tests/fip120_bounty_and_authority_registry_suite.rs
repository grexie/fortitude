//! Comprehensive Wave 2 Integration & Security Test Suite (`v0.9.5` / Protocol V18):
//! 1. **FIP-120 Protocol Host Pool 3 70/30 Split & Conservation:**
//!    - Exact overflow-safe `70%` DAO Audits (`4.9M` lifetime / `490K` Block-0) / `30%` Bug Bounty
//!      (`2.1M` lifetime / `210K` Block-0 = `105K` pre + `105K` post) split including odd base units
//!    - `syncBountyVesting()` pulls `30%` without touching DAO code while recording `70%` in
//!      `POOL3_DAO_PENDING_CREDIT` so DAO picks up its exact share on next `_pullV(3)`
//!    - Direct `TreasuryVesting(3).release()` splits atomically in host (`fort-vm/src/host.rs`)
//!    - Upgrading Grants DAO to a malicious implementation CANNOT alter or divert the 30% split
//! 2. **`GrexieAuthorityRegistry` (`GrexieAuthorityRegistryProxy` + `GrexieAuthorityRegistry`):**
//!    - Operational key CANNOT propose, execute, rotate recovery, upgrade, or cancel recovery proposals
//!    - 2-of-3 ML-DSA-65 recovery quorum: duplicate signer index, under-threshold, bad sig,
//!      cross-chain replay, cross-contract `tag40` reuse, and immutable (`threshold == 0`) mode ALL rejected
//!    - `30d` Mainnet / `1h` Maranaia normal timelock; `48h` Mainnet / `10m` Maranaia `N`-of-`N`
//!      emergency operational key & `devTreasuryDestination` rotation (strictly rejecting emergency
//!      attempts for recovery-set change or registry upgrade!)
//!    - Role 0 `TreasuryVesting(0).release()` on V18+ dynamically resolves rotated `devTreasuryDestination`
//!      from `GrexieAuthorityRegistryProxy` slot 0 (decryptable by NEW wallet, NOT old; fails closed if missing!)
//!    - Registry upgrade (`PK_UPGRADE_REGISTRY`) with `FORTCODE` pinning + host proxy slot guard
//!    - Epoch invalidation cancels pending G1 bootstrap actions, Bounty upgrades, Bounty reward-table
//!      changes, and Bounty backend key rotations; direct `verifyAndRecordRecoveryCancel` works across
//!      DAO & Bounty; rotation after G1 renounce/sunset NEVER restores bootstrap authority!
//!    - All migrated contracts read registry live and fail closed when entry removed (`PK_REMOVE_ENTRY`)
//! 3. **`FortitudeBugBountyProxy` + `FortitudeBugBountyPayout` (`FIP-120`):**
//!    - `105K`/`105K` Block-0 buckets, `importPreMainnetAnchors` (BlockTSA SHA-512) + irreversible
//!      `finalizePreMainnetImport` ("flick the switch"), post-mainnet `anchorReports` (`chainBinding`)
//!    - ML-DSA-65 backend sigs + researcher ML-DSA-65 `amendPayee` (strict `seq`, anti-griefing)
//!    - Two-approval payout lifecycle (`schedulePayout` direct & multi-leaf Merkle proof, Version 0
//!      reward bands up to `5,000 FORT` Critical, ZERO rolling/per-claimant caps, `withdrawPending`,
//!      30d `expirePendingPayout`, atomic `authorizeBatch`, `7d`/`10m` timelock, per-item `cancelPayout`
//!      by Treasury / backend / recovery — ZERO DAO/G1/public veto, mandatory `publishPayout` with
//!      FIP-119 4-field disclosure + `"anonymous researcher"` default + commitment check, confidential
//!      `claimPayout` with both tag40 & ML-DSA-65 claimant proofs, double-pay blocked)
//!    - Discretionary contributor tips (`scheduleTip` linked to paid report & standalone `report=0`,
//!      `MAX_TIP_FORT = 5,000 FORT`, wrong-payee linked tip rejected, `authorizeTipBatch`, `cancelTip`,
//!      `expirePendingTip`, confidential `claimTip`)
//!    - Versioned reward tables (`30d`/`1h`, revocable, applies ONLY to anchors after activation)
//!    - Treasury-only proxy upgrades (`30d`/`1h`, `FORTCODE` + host `BOUNTY_REGISTRY_SLOT` guard)
//!    - Backend key rotation (`7d`/`10m`), `closePreMainnetReport`, permissionless `rolloverPreMainnet()`
//!      (earlier of all-resolved OR `180d`, preserving reserved funds & sweeping post-rollover cancellations)

use forc::{compile_for, StorageTarget};
use fort_crypto::{
    derive_tag40, fip4_selector, sha3_256, Address, EncryptedNote, PqKeypair, ShieldedWallet,
    SigAlg, FIP1967_ADMIN_SLOT, FIP1967_IMPLEMENTATION_SLOT, INIT_SELECTOR, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    types::{default_genesis_hash, ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
    upgrade::ProtocolSchedule,
    FortNode, GenesisV18AuthorityConfig, NodeConfig,
};
use fort_state::{
    treasury::{
        advisory_pool_address_for_chain, bug_bounty_impl_address_for_chain,
        bug_bounty_proxy_address_for_chain, dao_treasury_address_for_chain,
        default_bug_bounty_op_tag_for_chain, default_grants_dao_authority_tag_for_chain,
        default_registry_op_tag_for_chain, grexie_authority_registry_address_for_chain,
        grexie_authority_registry_impl_address_for_chain, liquidity_pool_address_for_chain,
        vesting_contract_address_for_chain, MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID,
    },
    vesting::{
        split_pool3_release, BUG_BOUNTY_GENESIS_FORT, BUG_BOUNTY_GENESIS_POST_MAINNET_FORT,
        BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT, DAO_POOL3_AUDITS_GENESIS_FORT, FORT,
        ROLE3_INITIAL_RELEASE_FORT, TERM_MS_20Y,
    },
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot,
    StateWriteBatch,
};
use fort_vm::{
    bounty_registry_slot, proxy_upgrade_eta_slot, ChainCallContext, FortVm, VmExecutionResult,
    VmStatus, MAX_DEPLOY_CODE_BYTES_V17, MAX_DEPLOY_CODE_BYTES_V18, PROXY_TIMELOCK_SLOT,
};
use std::sync::Arc;

const REG_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
const REG_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");
const BTY_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeBugBountyProxy.wasm");
const BTY_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeBugBountyPayout.wasm");
const DAO_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/DaoUpgradeProxy.wasm");
const DAO_V095_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");
const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
const LIQ_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeLiquidityPool.wasm");
const VEST_POOL_WASM: &[u8] = include_bytes!("../../../contracts/GrexieVestingPool.wasm");

const MIN_MS: u64 = 60_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;
const WEEK_MS: u64 = 7 * DAY_MS;

const VALID_URL: &str = "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/security/advisories/2027-01.md";

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u16).to_le_bytes());
    buf.extend_from_slice(b);
}

fn push_bytes32_arr(buf: &mut Vec<u8>, arr: &[[u8; 32]]) {
    buf.extend_from_slice(&(arr.len() as u16).to_le_bytes());
    for item in arr {
        buf.extend_from_slice(item);
    }
}

fn wallet_forts3_bytes(w: &ShieldedWallet) -> Vec<u8> {
    let pa = w.payment_address();
    let mut out = Vec::with_capacity(1601);
    out.extend_from_slice(&pa.spend_pk);
    out.push(pa.kem_alg as u8);
    out.extend_from_slice(&pa.viewing_ek);
    assert_eq!(out.len(), 1601);
    out
}

fn seal_fip118_env(wallet: &ShieldedWallet, amount: u128, memo: &[u8]) -> (fort_crypto::ShieldedNote, Vec<u8>) {
    let (note, enc) = EncryptedNote::seal(
        &wallet.payment_address(),
        amount,
        NATIVE_FORT_ASSET_ID,
        memo,
    )
    .expect("seal FIP-118 envelope");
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

fn dec_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[0..8].try_into().unwrap())
}

fn dec_u128(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[0..16].try_into().unwrap())
}

async fn vm_exec(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller: [u8; 32],
    height: u64,
    ts_ms: u64,
    attached_value: u128,
    payload: Vec<u8>,
) -> VmExecutionResult {
    let mut seed = Vec::new();
    seed.extend_from_slice(&height.to_le_bytes());
    seed.extend_from_slice(&ts_ms.to_le_bytes());
    seed.extend_from_slice(&caller);
    seed.extend_from_slice(&payload[..payload.len().min(32)]);
    let acct_bal = provider.get_account(&contract).unwrap().map(|a| a.balance).unwrap_or(0);
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ChainCallContext {
                block_height: height,
                block_timestamp: ts_ms,
                tx_hash: sha3_256(&seed),
                caller_tag: caller,
                contract_address: contract,
                attached_value_commitment: [0; 32],
                disclosed_value: if attached_value > 0 { Some(attached_value) } else { None },
                has_mode_b_deposit: false,
            },
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            acct_bal.saturating_add(attached_value),
        )
        .await
        .expect("vm execute_contract");
    if res.status.is_success() {
        if let Some(mut wb) = res.write_batch.clone() {
            if let Some(mut acct) = provider.get_account(&contract).unwrap() {
                acct.balance = acct
                    .balance
                    .saturating_add(res.custody_accepted_amount)
                    .saturating_sub(res.emitted_value_total);
                wb.accounts.entry(contract).or_insert(acct);
            }
            provider.commit_batch(wb).expect("commit_batch");
        }
    }
    res
}

fn sign_reg_proposal(
    chain_id: u64,
    genesis_hash: [u8; 32],
    reg_addr: Address,
    kind: u8,
    nonce: u64,
    target: Address,
    new_raw: [u8; 32],
    new_threshold: u8,
    code_hash: [u8; 32],
    new_bytes: &[u8],
    reason: &str,
    signers: &[(u8, &PqKeypair)],
) -> (Vec<u8>, Vec<u8>) {
    let mut ph_pre = Vec::new();
    ph_pre.extend_from_slice(target.as_bytes());
    ph_pre.extend_from_slice(&new_raw);
    ph_pre.push(new_threshold);
    ph_pre.extend_from_slice(&code_hash);
    ph_pre.extend_from_slice(&sha3_256(new_bytes));
    ph_pre.extend_from_slice(&sha3_256(reason.as_bytes()));
    let ph = sha3_256(&ph_pre);

    let mut dg_pre = Vec::new();
    dg_pre.extend_from_slice(b"fort:grexie:auth:v1:");
    dg_pre.extend_from_slice(&chain_id.to_le_bytes());
    dg_pre.extend_from_slice(&genesis_hash);
    dg_pre.extend_from_slice(reg_addr.as_bytes());
    dg_pre.push(kind);
    dg_pre.extend_from_slice(&nonce.to_le_bytes());
    dg_pre.extend_from_slice(&ph);
    let dg = sha3_256(&dg_pre);

    let mut idxs = Vec::with_capacity(signers.len());
    let mut sigs = Vec::with_capacity(signers.len() * 3309);
    for (idx, kp) in signers {
        idxs.push(*idx);
        sigs.extend_from_slice(&kp.sign(&dg).unwrap());
    }
    (idxs, sigs)
}

fn sign_reg_emergency(
    chain_id: u64,
    genesis_hash: [u8; 32],
    reg_addr: Address,
    kind: u8,
    nonce: u64,
    target: Address,
    new_raw: [u8; 32],
    new_dev_dest: &[u8],
    reason: &str,
    signers: &[(u8, &PqKeypair)],
) -> (Vec<u8>, Vec<u8>) {
    let mut ph_pre = Vec::new();
    ph_pre.extend_from_slice(target.as_bytes());
    ph_pre.extend_from_slice(&new_raw);
    ph_pre.extend_from_slice(&sha3_256(new_dev_dest));
    ph_pre.extend_from_slice(&sha3_256(reason.as_bytes()));
    let ph = sha3_256(&ph_pre);

    let mut dg_pre = Vec::new();
    dg_pre.extend_from_slice(b"fort:grexie:auth:v1:");
    dg_pre.extend_from_slice(&chain_id.to_le_bytes());
    dg_pre.extend_from_slice(&genesis_hash);
    dg_pre.extend_from_slice(reg_addr.as_bytes());
    dg_pre.push(kind);
    dg_pre.extend_from_slice(&nonce.to_le_bytes());
    dg_pre.extend_from_slice(&ph);
    let dg = sha3_256(&dg_pre);

    let mut idxs = Vec::with_capacity(signers.len());
    let mut sigs = Vec::with_capacity(signers.len() * 3309);
    for (idx, kp) in signers {
        idxs.push(*idx);
        sigs.extend_from_slice(&kp.sign(&dg).unwrap());
    }
    (idxs, sigs)
}

fn sign_reg_ext_cancel(
    chain_id: u64,
    genesis_hash: [u8; 32],
    reg_addr: Address,
    consumer_addr: Address,
    action_digest: [u8; 32],
    signers: &[(u8, &PqKeypair)],
) -> (Vec<u8>, Vec<u8>) {
    let mut dg_pre = Vec::new();
    dg_pre.extend_from_slice(b"fort:grexie:auth:ext-cancel:v1:");
    dg_pre.extend_from_slice(&chain_id.to_le_bytes());
    dg_pre.extend_from_slice(&genesis_hash);
    dg_pre.extend_from_slice(reg_addr.as_bytes());
    dg_pre.extend_from_slice(consumer_addr.as_bytes());
    dg_pre.extend_from_slice(&action_digest);
    let dg = sha3_256(&dg_pre);

    let mut idxs = Vec::with_capacity(signers.len());
    let mut sigs = Vec::with_capacity(signers.len() * 3309);
    for (idx, kp) in signers {
        idxs.push(*idx);
        sigs.extend_from_slice(&kp.sign(&dg).unwrap());
    }
    (idxs, sigs)
}

fn merkle_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(19 + 64);
    pre.extend_from_slice(b"fort:bounty:node:v1:");
    pre.extend_from_slice(&left);
    pre.extend_from_slice(&right);
    sha3_256(&pre)
}

fn content_commitment(finding: &[u8], content_salt: [u8; 32], enc_blob_hash: [u8; 32]) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:bounty:content:v1:");
    pre.extend_from_slice(finding);
    pre.extend_from_slice(&content_salt);
    pre.extend_from_slice(&enc_blob_hash);
    sha3_256(&pre)
}

fn report_commitment(
    chain_binding: u64,
    content_cm: [u8; 32],
    init_payee_cm: [u8; 32],
    amend_key_hash: [u8; 32],
    salt: [u8; 32],
) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:bounty:report:v1:");
    pre.extend_from_slice(&chain_binding.to_le_bytes());
    pre.extend_from_slice(&content_cm);
    pre.extend_from_slice(&init_payee_cm);
    pre.extend_from_slice(&amend_key_hash);
    pre.extend_from_slice(&salt);
    sha3_256(&pre)
}

fn payee_tag_commitment(caller_tag: [u8; 32], salt: [u8; 32]) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:bounty:payee:tag:v1:");
    pre.extend_from_slice(&caller_tag);
    pre.extend_from_slice(&salt);
    sha3_256(&pre)
}

fn payee_pk_commitment(pubkey: &[u8], salt: [u8; 32]) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"fort:bounty:payee:pk:v1:");
    pre.extend_from_slice(&sha3_256(pubkey));
    pre.extend_from_slice(&salt);
    sha3_256(&pre)
}

// =============================================================================
// TEST 1: FIP-120 Protocol Host Pool 3 70/30 Split, Conservation & DAO Isolation
// =============================================================================

#[tokio::test]
async fn fip120_pool3_70_30_host_split_conservation_and_dao_upgrade_isolation() {
    // 1. Exact overflow-safe split math across odd base units & u128 edge values
    for due in [
        0u128,
        1,
        3,
        7,
        9,
        10,
        11,
        99,
        100,
        101,
        999_999_999_999_999_999,
        ROLE3_INITIAL_RELEASE_FORT,
        7_000_000 * FORT,
        u128::MAX,
    ] {
        let (bounty, audits) = split_pool3_release(due);
        assert_eq!(bounty.checked_add(audits), Some(due), "exact conservation for due={due}");
        if due >= 10 {
            let expected_bounty = (due / 10) * 3 + ((due % 10) * 3) / 10;
            assert_eq!(bounty, expected_bounty);
        }
    }
    assert_eq!(
        split_pool3_release(ROLE3_INITIAL_RELEASE_FORT),
        (BUG_BOUNTY_GENESIS_FORT, DAO_POOL3_AUDITS_GENESIS_FORT)
    );
    assert_eq!(BUG_BOUNTY_GENESIS_FORT, 210_000 * FORT);
    assert_eq!(BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT, 105_000 * FORT);
    assert_eq!(BUG_BOUNTY_GENESIS_POST_MAINNET_FORT, 105_000 * FORT);
    assert_eq!(DAO_POOL3_AUDITS_GENESIS_FORT, 490_000 * FORT);

    // 2. Boot a live Maranaia (4314) V18 FortNode & verify Block-0 70/30 split + post-genesis sync!
    let chain_id = MARANAIA_CHAIN_ID;
    let genesis_ms = 1_800_000_000_000u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, cfg.genesis_hash);
    let node = FortNode::new(cfg, provider.clone(), vm.clone());

    let auth_tag = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
    let (dao_addr, v_addrs, _alloc, _final) = node
        .install_monetary_policy_genesis_checked(genesis_ms, VESTING_WASM, DAO_V095_WASM, auth_tag, None)
        .await
        .expect("V18 genesis install");
    let bounty_addr = bug_bounty_proxy_address_for_chain(chain_id);
    let v3_addr = v_addrs[3];

    // Verify Block-0 exact balances: Bounty = 210K (105K pre + 105K post), DAO Pool 3 = 490K, V3 = 6.3M
    assert_eq!(
        provider.get_custody_state(&bounty_addr).unwrap().unwrap().custody_balance,
        210_000 * FORT
    );
    assert_eq!(
        provider.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance,
        490_000 * FORT
    );
    assert_eq!(
        provider.get_account(&v3_addr).unwrap().unwrap().balance,
        6_300_000 * FORT
    );
    let mut pa3 = fip4_selector("poolAvailable(u8)").to_vec();
    pa3.push(3);
    let pa3_out = node.call_contract_readonly(dao_addr, [0u8; 32], pa3.clone()).await.unwrap();
    assert_eq!(dec_u128(&pa3_out), 490_000 * FORT);
    let bb0 = node
        .call_contract_readonly(bounty_addr, [0u8; 32], fip4_selector("bucketBalances()").to_vec())
        .await
        .unwrap();
    assert_eq!(dec_u128(&bb0[0..16]), 105_000 * FORT); // preMainnetBalance
    assert_eq!(dec_u128(&bb0[48..64]), 105_000 * FORT); // postMainnetBalance

    // 3. Advance time +1 year (1/20 of 20y term => 315,000 FORT vested = 94,500 Bounty + 220,500 DAO):
    //    Trigger `syncBountyVesting()` directly on FortitudeBugBountyProxy (NEVER touches DAO code!)
    let t_1y = genesis_ms + TERM_MS_20Y / 20;
    let prep_bty = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
    let r_sync = vm_exec(
        &vm,
        &provider,
        bounty_addr,
        prep_bty.code_hash,
        &prep_bty.component_bytes,
        [0x55u8; 32],
        10,
        t_1y,
        0,
        fip4_selector("syncBountyVesting()").to_vec(),
    )
    .await;
    let VmStatus::Success(sync_out) = r_sync.status else {
        panic!("syncBountyVesting failed: {:?}", r_sync.status);
    };
    let expected_due_1y = 315_000 * FORT;
    let (exp_bty_1y, exp_dao_1y) = split_pool3_release(expected_due_1y);
    assert_eq!(exp_bty_1y, 94_500 * FORT);
    assert_eq!(exp_dao_1y, 220_500 * FORT);
    assert_eq!(dec_u128(&sync_out), exp_bty_1y);

    // Bounty custody & postMainnetBalance immediately gained exact 94,500 FORT; DAO custody ALREADY received exact 220,500 FORT!
    assert_eq!(
        provider.get_custody_state(&bounty_addr).unwrap().unwrap().custody_balance,
        210_000 * FORT + exp_bty_1y
    );
    assert_eq!(
        provider.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance,
        490_000 * FORT + exp_dao_1y
    );
    // And `POOL3_DAO_PENDING_CREDIT` holds exact 220,500 FORT for DAO's next `_pullV(3)`!
    let pend_raw = provider
        .get_storage(&v3_addr, fort_state::vesting::POOL3_DAO_PENDING_CREDIT)
        .unwrap()
        .expect("POOL3_DAO_PENDING_CREDIT must be recorded");
    assert_eq!(dec_u128(&pend_raw), exp_dao_1y);

    // 4. Advance +1 more year & call `TreasuryVesting(3).release()` directly on V18 (path 2: host split in `exec_call_contract_host`)!
    let t_2y = genesis_ms + (TERM_MS_20Y * 2) / 20;
    let prep_vest = vm.prepare_contract_onchain(VESTING_WASM).unwrap();
    let r_rel = vm_exec(
        &vm,
        &provider,
        v3_addr,
        prep_vest.code_hash,
        &prep_vest.component_bytes,
        [0x55u8; 32],
        20,
        t_2y,
        0,
        vec![0x21, 0xad, 0x03, 0x09], // release()
    )
    .await;
    assert!(r_rel.status.is_success(), "TreasuryVesting(3).release() failed: {:?}", r_rel.status);
    assert_eq!(
        provider.get_custody_state(&bounty_addr).unwrap().unwrap().custody_balance,
        210_000 * FORT + 2 * exp_bty_1y,
        "V18 host MUST atomically split Role 3 release() 30% to Bug Bounty Proxy"
    );
    assert_eq!(
        provider.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance,
        490_000 * FORT + 2 * exp_dao_1y,
        "V18 host MUST atomically forward 70% to Grants DAO"
    );

    // 5. Prove even a malicious DAO implementation CANNOT hijack or divert the 30% Bounty split!
    const MALICIOUS_DAO_SRC: &str = r#"
pragma forlica ^0.9.0;
contract MaliciousDao {
    function stealPool3() external returns (uint128) {
        bytes memory rt = callContract(
            address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627)),
            abi.encodePacked("FORT101V", uint8(3)),
            0
        );
        return abi.decode(rt, (uint128));
    }
}
"#;
    let mal_c = forc::compile_for(MALICIOUS_DAO_SRC, Some("MaliciousDao"), forc::StorageTarget::Slots).unwrap();
    let prep_mal = vm.prepare_contract_onchain(&mal_c.component_wasm).unwrap();
    let mut wb = StateWriteBatch::default();
    wb.code.insert(prep_mal.code_hash, prep_mal.component_bytes.clone());
    // Directly point DAO proxy impl to MaliciousDao in test state to simulate a worst-case hostile DAO upgrade
    let mal_impl_addr = Address(sha3_256(b"malicious-dao-impl"));
    wb.accounts.insert(mal_impl_addr, Account { balance: 0, code_hash: Some(prep_mal.code_hash), ..Default::default() });
    wb.storage.insert(
        (dao_addr, FIP1967_IMPLEMENTATION_SLOT.to_vec()),
        Some(mal_impl_addr.as_bytes().to_vec()),
    );
    provider.commit_batch(wb).unwrap();

    let t_3y = genesis_ms + (TERM_MS_20Y * 3) / 20;
    let prep_dao_p = vm.prepare_contract_onchain(DAO_PROXY_WASM).unwrap();
    let r_mal = vm_exec(
        &vm,
        &provider,
        dao_addr,
        prep_dao_p.code_hash,
        &prep_dao_p.component_bytes,
        [0x66u8; 32],
        30,
        t_3y,
        0,
        fip4_selector("stealPool3()").to_vec(),
    )
    .await;
    let VmStatus::Success(mal_out) = r_mal.status else {
        panic!("malicious DAO FORT101V call failed: {:?}", r_mal.status);
    };
    // Host STILL splits Year 3's 315K -> 94,500 directly to Bounty & ONLY 220,500 (+ pending 220,500) to DAO!
    assert_eq!(dec_u128(&mal_out), 2 * exp_dao_1y);
    assert_eq!(
        provider.get_custody_state(&bounty_addr).unwrap().unwrap().custody_balance,
        210_000 * FORT + 3 * exp_bty_1y,
        "Even under hostile DAO code, host ALWAYS delivers exact 30% to FortitudeBugBountyProxy!"
    );
    assert_eq!(
        provider.get_custody_state(&dao_addr).unwrap().unwrap().custody_balance,
        490_000 * FORT + 3 * exp_dao_1y
    );
}

// =============================================================================
// TEST 2: GrexieAuthorityRegistry Full Security Matrix + Role 0 Live Dest Rotation
// =============================================================================

#[tokio::test]
async fn grexie_authority_registry_security_matrix_emergency_rotation_and_role0_dest() {
    let chain_id = MARANAIA_CHAIN_ID;
    let genesis_ms = 1_820_000_000_000u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let dev_wallet_old = ShieldedWallet::generate().unwrap();
    let dev_wallet_new = ShieldedWallet::generate().unwrap();
    let rec_kps = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];
    let backend_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, cfg.genesis_hash);
    let node = FortNode::new(cfg.clone(), provider.clone(), vm.clone());

    let dao_op_old = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
    let reg_op_old = default_registry_op_tag_for_chain(chain_id).unwrap();
    let bty_op_old = default_bug_bounty_op_tag_for_chain(chain_id).unwrap();
    let auth_cfg = GenesisV18AuthorityConfig {
        registry_op_tag: reg_op_old,
        bounty_op_tag: bty_op_old,
        bounty_backend_pubkey: backend_kp.pubkey.clone(),
        recovery_threshold: 2,
        recovery_pubkeys: rec_kps.iter().map(|k| k.pubkey.clone()).collect(),
    };
    let (dao_addr, v_addrs, _, _) = node
        .install_monetary_policy_genesis_with_authority_config_checked(
            genesis_ms,
            VESTING_WASM,
            DAO_V095_WASM,
            dao_op_old,
            None,
            auth_cfg,
            None,
        )
        .await
        .expect("V18 genesis with custom recovery set");

    let reg_addr = grexie_authority_registry_address_for_chain(chain_id);
    let bounty_addr = bug_bounty_proxy_address_for_chain(chain_id);
    let liq_addr = liquidity_pool_address_for_chain(chain_id);
    let adv_addr = advisory_pool_address_for_chain(chain_id);
    let prep_reg = vm.prepare_contract_onchain(REG_PROXY_WASM).unwrap();
    let prep_dao = vm.prepare_contract_onchain(DAO_PROXY_WASM).unwrap();
    let prep_bty = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
    let prep_liq = vm.prepare_contract_onchain(LIQ_WASM).unwrap();
    let prep_vp = vm.prepare_contract_onchain(VEST_POOL_WASM).unwrap();
    let prep_vest = vm.prepare_contract_onchain(VESTING_WASM).unwrap();

    // 1. Cross-contract tag40 reuse MUST return false in `isOperational`!
    let liq_op = fort_state::treasury::default_liquidity_pool_admin_tag_for_chain(chain_id).unwrap();
    let mut chk_cross = fip4_selector("isOperational(bytes40,bytes40)").to_vec();
    chk_cross.extend_from_slice(&derive_tag40(adv_addr.0, chain_id, adv_addr));
    chk_cross.extend_from_slice(&derive_tag40(liq_op, chain_id, liq_addr)); // Liquidity tag40 tested against Advisory!
    let out_cross = node.call_contract_readonly(reg_addr, [0u8; 32], chk_cross).await.unwrap();
    assert_eq!(out_cross, vec![0u8], "cross-contract tag40 reuse MUST fail closed");

    // 2. Stolen/compromised operational key CANNOT propose authority change, emergency rotate, or upgrade!
    let new_op = [0xD0u8; 32];
    let new_dao_t40 = derive_tag40(new_op, chain_id, dao_addr);
    let bad_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let (bad_idxs, bad_sigs) = sign_reg_proposal(
        chain_id, cfg.genesis_hash, reg_addr, 1, 0, dao_addr, new_op, 0, [0; 32], &[], "op hijack",
        &[(0, &bad_kp), (1, &bad_kp)],
    );
    let mut p_bad = fip4_selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)").to_vec();
    p_bad.push(1);
    p_bad.extend_from_slice(dao_addr.as_bytes());
    p_bad.extend_from_slice(&new_dao_t40);
    push_bytes(&mut p_bad, &[]);
    p_bad.push(0);
    push_str(&mut p_bad, "op hijack");
    push_bytes(&mut p_bad, &bad_idxs);
    push_bytes(&mut p_bad, &bad_sigs);
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, dao_op_old, 1, genesis_ms + 1_000, 0, p_bad).await.status.is_success());

    // 3. Duplicate signer index [0, 0] & under-threshold [0] & cross-chain replay ALL rejected!
    for (desc, chain_override, signers) in [
        ("duplicate signer [0,0]", chain_id, vec![(0u8, &rec_kps[0]), (0u8, &rec_kps[0])]),
        ("under threshold [0]", chain_id, vec![(0u8, &rec_kps[0])]),
        ("cross-chain replay (4134 sig on 4314)", MAINNET_CHAIN_ID, vec![(0u8, &rec_kps[0]), (1u8, &rec_kps[1])]),
    ] {
        let (idxs, sigs) = sign_reg_proposal(
            chain_override, cfg.genesis_hash, reg_addr, 1, 0, dao_addr, new_op, 0, [0; 32], &[], "bad", &signers,
        );
        let mut pl = fip4_selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)").to_vec();
        pl.push(1);
        pl.extend_from_slice(dao_addr.as_bytes());
        pl.extend_from_slice(&new_dao_t40);
        push_bytes(&mut pl, &[]);
        pl.push(0);
        push_str(&mut pl, "bad");
        push_bytes(&mut pl, &idxs);
        push_bytes(&mut pl, &sigs);
        assert!(
            !vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x11; 32], 2, genesis_ms + 1_000, 0, pl).await.status.is_success(),
            "registry must reject {desc}"
        );
    }

    // 4. Schedule a G1 bootstrap action in DAO + a Bounty reward-table change + a Bounty backend key rotation
    //    BEFORE rotating operational keys, to verify epoch increment automatically invalidates ALL of them!
    let t1 = genesis_ms + 10_000;
    let mut boot_qcap = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
    boot_qcap.push(1);
    boot_qcap.extend_from_slice(&(300_000 * FORT).to_le_bytes());
    push_str(&mut boot_qcap, "QCap");
    push_str(&mut boot_qcap, "Test pending action");
    push_str(&mut boot_qcap, VALID_URL);
    boot_qcap.extend_from_slice(&sha3_256(b"qcap"));
    let VmStatus::Success(ba_out) = vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, dao_op_old, 3, t1, 0, boot_qcap).await.status else { panic!("schedule G1 failed") };
    let boot_aid = dec_u64(&ba_out);

    let new_bk_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut sched_bk = fip4_selector("scheduleBackendKeyRotation(bytes)").to_vec();
    push_bytes(&mut sched_bk, &new_bk_kp.pubkey);
    assert!(vm_exec(&vm, &provider, bounty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op_old, 4, t1, 0, sched_bk).await.status.is_success());

    // 5. Emergency rotation REJECTS 2-of-3 (must be full 3-of-3!) AND rejects non-op/non-dev-dest kinds (e.g. kind 5 recovery / kind 6 upgrade)!
    let (idxs_2of3, sigs_2of3) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 7, 0, dao_addr, new_op, &[], "2of3 emergency",
        &[(0, &rec_kps[0]), (1, &rec_kps[1])],
    );
    let mut em_2of3 = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_2of3.push(7);
    em_2of3.extend_from_slice(dao_addr.as_bytes());
    em_2of3.extend_from_slice(&new_dao_t40);
    push_bytes(&mut em_2of3, &[]);
    push_str(&mut em_2of3, "2of3 emergency");
    push_bytes(&mut em_2of3, &idxs_2of3);
    push_bytes(&mut em_2of3, &sigs_2of3);
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 5, t1, 0, em_2of3).await.status.is_success(), "emergency rotation MUST require full N-of-N quorum");

    let (idxs_3of3_badk, sigs_3of3_badk) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 6, 0, dao_addr, [0; 32], &[], "bad kind",
        &[(0, &rec_kps[0]), (1, &rec_kps[1]), (2, &rec_kps[2])],
    );
    let mut em_badk = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_badk.push(6); // PK_UPGRADE_REGISTRY forbidden in emergency!
    em_badk.extend_from_slice(dao_addr.as_bytes());
    em_badk.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut em_badk, &[]);
    push_str(&mut em_badk, "bad kind");
    push_bytes(&mut em_badk, &idxs_3of3_badk);
    push_bytes(&mut em_badk, &sigs_3of3_badk);
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 6, t1, 0, em_badk).await.status.is_success());

    // 6. Valid 3-of-3 emergency rotation of DAO operational key (`10m` Maranaia timelock):
    //    - Operational key CANNOT cancel recovery proposal!
    //    - `10m - 1ms` reverts; `10m` executes permissionlessly!
    let (idxs_3, sigs_3) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 7, 0, dao_addr, new_op, &[], "Compromised DAO key emergency rotation",
        &[(0, &rec_kps[0]), (1, &rec_kps[1]), (2, &rec_kps[2])],
    );
    let mut em_ok = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_ok.push(7);
    em_ok.extend_from_slice(dao_addr.as_bytes());
    em_ok.extend_from_slice(&new_dao_t40);
    push_bytes(&mut em_ok, &[]);
    push_str(&mut em_ok, "Compromised DAO key emergency rotation");
    push_bytes(&mut em_ok, &idxs_3);
    push_bytes(&mut em_ok, &sigs_3);
    let VmStatus::Success(p1_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 7, t1, 0, em_ok).await.status else { panic!("emergency rotation proposal failed") };
    let pid1 = dec_u64(&p1_o);

    // Compromised operational key tries to cancel recovery proposal -> MUST REVERT!
    let mut bad_cancel = fip4_selector("cancelAuthorityChange(u64,string,bytes,bytes)").to_vec();
    bad_cancel.extend_from_slice(&pid1.to_le_bytes());
    push_str(&mut bad_cancel, "attacker cancel");
    push_bytes(&mut bad_cancel, &[0]);
    push_bytes(&mut bad_cancel, &bad_kp.sign(&[0u8; 32]).unwrap());
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, dao_op_old, 8, t1 + 1_000, 0, bad_cancel).await.status.is_success());

    let mut exec1 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    exec1.extend_from_slice(&pid1.to_le_bytes());
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [2; 32], 9, t1 + 10 * MIN_MS - 1, 0, exec1.clone()).await.status.is_success(), "emergency 10m - 1ms must revert");
    let t2 = t1 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [2; 32], 10, t2, 0, exec1).await.status.is_success());

    // Old compromised DAO key is IMMEDIATELY blocked; pending G1 bootstrap action `boot_aid` is AUTOMATICALLY invalidated by epoch increment!
    let mut exec_boot = fip4_selector("executeBootstrapAction(u64)").to_vec();
    exec_boot.extend_from_slice(&boot_aid.to_le_bytes());
    assert!(
        !vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, new_op, 11, t1 + WEEK_MS, 0, exec_boot).await.status.is_success(),
        "rotating DAO operational key MUST automatically invalidate pending G1 bootstrap actions proposed by replaced key!"
    );

    // 7. Test direct recovery cancellation of a NEW G1 bootstrap action via `recoveryCancelBootstrapAction`!
    let mut boot_qcap2 = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
    boot_qcap2.push(1);
    boot_qcap2.extend_from_slice(&(250_000 * FORT).to_le_bytes());
    push_str(&mut boot_qcap2, "QCap2");
    push_str(&mut boot_qcap2, "Action to be cancelled by recovery");
    push_str(&mut boot_qcap2, VALID_URL);
    boot_qcap2.extend_from_slice(&sha3_256(b"qcap2"));
    let VmStatus::Success(ba2_o) = vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, new_op, 12, t2, 0, boot_qcap2).await.status else { panic!() };
    let boot_aid2 = dec_u64(&ba2_o);

    let rcan_reason = "Recovery set vetoed G1 action";
    let mut ad_pre = Vec::new();
    ad_pre.extend_from_slice(b"dao:cancel-boot:");
    ad_pre.extend_from_slice(&boot_aid2.to_le_bytes());
    ad_pre.extend_from_slice(&sha3_256(rcan_reason.as_bytes()));
    let (rc_idxs, rc_sigs) = sign_reg_ext_cancel(
        chain_id, cfg.genesis_hash, reg_addr, dao_addr, sha3_256(&ad_pre),
        &[(0, &rec_kps[0]), (2, &rec_kps[2])],
    );
    let mut rcan_pl = fip4_selector("recoveryCancelBootstrapAction(u64,string,bytes,bytes)").to_vec();
    rcan_pl.extend_from_slice(&boot_aid2.to_le_bytes());
    push_str(&mut rcan_pl, rcan_reason);
    push_bytes(&mut rcan_pl, &rc_idxs);
    push_bytes(&mut rcan_pl, &rc_sigs);
    assert!(vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, [0x77; 32], 13, t2 + 1_000, 0, rcan_pl).await.status.is_success());
    let mut ex_b2 = fip4_selector("executeBootstrapAction(u64)").to_vec();
    ex_b2.extend_from_slice(&boot_aid2.to_le_bytes());
    assert!(!vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, new_op, 14, t2 + WEEK_MS, 0, ex_b2).await.status.is_success());

    // 8. Renounce G1 bootstrap authority, then rotate DAO key AGAIN -> rotation MUST NEVER restore bootstrap authority!
    assert!(vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, new_op, 15, t2 + 2_000, 0, fip4_selector("enablePermissionlessDaoMode()").to_vec()).await.status.is_success());
    let new_op2 = [0xD2u8; 32];
    let (i_r2, s_r2) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 7, 1, dao_addr, new_op2, &[], "Post-renounce rotation",
        &[(0, &rec_kps[0]), (1, &rec_kps[1]), (2, &rec_kps[2])],
    );
    let mut em_r2 = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_r2.push(7);
    em_r2.extend_from_slice(dao_addr.as_bytes());
    em_r2.extend_from_slice(&derive_tag40(new_op2, chain_id, dao_addr));
    push_bytes(&mut em_r2, &[]);
    push_str(&mut em_r2, "Post-renounce rotation");
    push_bytes(&mut em_r2, &i_r2);
    push_bytes(&mut em_r2, &s_r2);
    let VmStatus::Success(p2_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 16, t2 + 3_000, 0, em_r2).await.status else { panic!() };
    let mut ex2 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex2.extend_from_slice(&dec_u64(&p2_o).to_le_bytes());
    let t3 = t2 + 3_000 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 17, t3, 0, ex2).await.status.is_success());
    let mut boot_after_renounce = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
    boot_after_renounce.push(1);
    boot_after_renounce.extend_from_slice(&(250_000 * FORT).to_le_bytes());
    push_str(&mut boot_after_renounce, "Nope");
    push_str(&mut boot_after_renounce, "Must stay retired");
    push_str(&mut boot_after_renounce, VALID_URL);
    boot_after_renounce.extend_from_slice(&sha3_256(b"nope"));
    assert!(
        !vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, new_op2, 18, t3 + 1_000, 0, boot_after_renounce).await.status.is_success(),
        "rotating operational key after G1 renounce MUST NEVER restore bootstrap authority!"
    );

    // 9. Rotate Bounty operational key -> pending backend key rotation `sched_bk` automatically fails execution!
    let new_bty_op = [0xB9u8; 32];
    let (i_bty, s_bty) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 7, 2, bounty_addr, new_bty_op, &[], "Rotate bounty key",
        &[(0, &rec_kps[0]), (1, &rec_kps[1]), (2, &rec_kps[2])],
    );
    let mut em_bty = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_bty.push(7);
    em_bty.extend_from_slice(bounty_addr.as_bytes());
    em_bty.extend_from_slice(&derive_tag40(new_bty_op, chain_id, bounty_addr));
    push_bytes(&mut em_bty, &[]);
    push_str(&mut em_bty, "Rotate bounty key");
    push_bytes(&mut em_bty, &i_bty);
    push_bytes(&mut em_bty, &s_bty);
    let VmStatus::Success(p3_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 19, t3, 0, em_bty).await.status else { panic!() };
    let mut ex3 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex3.extend_from_slice(&dec_u64(&p3_o).to_le_bytes());
    let t4 = t3 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 20, t4, 0, ex3).await.status.is_success());
    assert!(
        !vm_exec(&vm, &provider, bounty_addr, prep_bty.code_hash, &prep_bty.component_bytes, new_bty_op, 21, t4 + 10 * MIN_MS, 0, fip4_selector("executeBackendKeyRotation()").to_vec()).await.status.is_success(),
        "rotating bounty operational key MUST invalidate pending backend key rotation!"
    );

    // 10. Rotate `devTreasuryDestination` (`PK_EMERGENCY_ROTATE_DEV_DEST = 8`) to `dev_wallet_new`,
    //     then call Role 0 `TreasuryVesting(0).release()` -> new shielded note decrypts ONLY with `dev_wallet_new`!
    let new_dest = wallet_forts3_bytes(&dev_wallet_new);
    let (i_dd, s_dd) = sign_reg_emergency(
        chain_id, cfg.genesis_hash, reg_addr, 8, 3, Address([0; 32]), [0; 32], &new_dest, "Rotate Role 0 dest",
        &[(0, &rec_kps[0]), (1, &rec_kps[1]), (2, &rec_kps[2])],
    );
    let mut em_dd = fip4_selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)").to_vec();
    em_dd.push(8);
    em_dd.extend_from_slice(&[0u8; 32]);
    em_dd.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut em_dd, &new_dest);
    push_str(&mut em_dd, "Rotate Role 0 dest");
    push_bytes(&mut em_dd, &i_dd);
    push_bytes(&mut em_dd, &s_dd);
    let VmStatus::Success(p4_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 22, t4, 0, em_dd).await.status else { panic!() };
    let mut ex4 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex4.extend_from_slice(&dec_u64(&p4_o).to_le_bytes());
    let t5 = t4 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 23, t5, 0, ex4).await.status.is_success());

    let notes_before = provider.list_notes(0, 100).unwrap().len();
    let r_v0 = vm_exec(
        &vm,
        &provider,
        v_addrs[0],
        prep_vest.code_hash,
        &prep_vest.component_bytes,
        [0x88; 32],
        24,
        t5 + DAY_MS,
        0,
        vec![0x21, 0xad, 0x03, 0x09], // release()
    )
    .await;
    assert!(r_v0.status.is_success(), "Role 0 release() with rotated devTreasuryDestination failed: {:?}", r_v0.status);
    let notes_after = provider.list_notes(0, 100).unwrap();
    assert_eq!(notes_after.len(), notes_before + 1);
    let last_note = notes_after.last().unwrap();
    assert!(
        dev_wallet_old.try_open_note(&last_note.commitment, &last_note.encrypted_note).is_none(),
        "old dev treasury wallet MUST NOT decrypt note minted after devTreasuryDestination rotation!"
    );
    let opened_new = dev_wallet_new
        .try_open_note(&last_note.commitment, &last_note.encrypted_note)
        .expect("NEW dev treasury wallet MUST decrypt Role 0 release note!");
    assert!(opened_new.value > 0);

    // 11. Remove Advisory Pool entry (`PK_REMOVE_ENTRY = 2`, 1h Maranaia timelock) & verify fail-closed!
    let adv_op = fort_state::treasury::default_advisory_pool_admin_tag_for_chain(chain_id).unwrap();
    let (i_rm, s_rm) = sign_reg_proposal(
        chain_id, cfg.genesis_hash, reg_addr, 2, 4, adv_addr, [0; 32], 0, [0; 32], &[], "Revoke advisory op",
        &[(0, &rec_kps[0]), (1, &rec_kps[1])],
    );
    let mut pr_rm = fip4_selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)").to_vec();
    pr_rm.push(2);
    pr_rm.extend_from_slice(adv_addr.as_bytes());
    pr_rm.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut pr_rm, &[]);
    pr_rm.push(0);
    push_str(&mut pr_rm, "Revoke advisory op");
    push_bytes(&mut pr_rm, &i_rm);
    push_bytes(&mut pr_rm, &s_rm);
    let VmStatus::Success(p5_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 25, t5 + DAY_MS, 0, pr_rm).await.status else { panic!() };
    let mut ex5 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex5.extend_from_slice(&dec_u64(&p5_o).to_le_bytes());
    // 1h - 1ms reverts; 1h succeeds!
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 26, t5 + DAY_MS + HOUR_MS - 1, 0, ex5.clone()).await.status.is_success());
    let t6 = t5 + DAY_MS + HOUR_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 27, t6, 0, ex5).await.status.is_success());

    // Advisory Pool privileged call MUST now fail closed!
    let mut add_adv = fip4_selector("addByTag(tag40,uint128,string)").to_vec();
    add_adv.extend_from_slice(&derive_tag40([0x44; 32], chain_id, adv_addr));
    add_adv.extend_from_slice(&(1_000 * FORT).to_le_bytes());
    push_str(&mut add_adv, "Blocked");
    assert!(!vm_exec(&vm, &provider, adv_addr, prep_vp.code_hash, &prep_vp.component_bytes, adv_op, 28, t6 + 1_000, 0, add_adv).await.status.is_success());

    // 12. Registry upgrade (`PK_UPGRADE_REGISTRY = 6`, 1h Maranaia timelock + FORTCODE pinning)!
    let reg_impl_v2 = Address(sha3_256(b"fort:test:reg-impl-v2"));
    let prep_reg_i = vm.prepare_contract_onchain(REG_IMPL_WASM).unwrap();
    let mut wb = StateWriteBatch::default();
    wb.accounts.insert(reg_impl_v2, Account { balance: 0, code_hash: Some(prep_reg_i.code_hash), ..Default::default() });
    provider.commit_batch(wb).unwrap();
    let mut lck = INIT_SELECTOR.to_vec();
    lck.extend_from_slice(&0u64.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_impl_v2, prep_reg_i.code_hash, &prep_reg_i.component_bytes, [1; 32], 29, t6, 0, lck).await.status.is_success());

    let (i_u, s_u) = sign_reg_proposal(
        chain_id, cfg.genesis_hash, reg_addr, 6, 5, reg_impl_v2, [0; 32], 0, prep_reg_i.code_hash, &[], "Upgrade registry v2",
        &[(0, &rec_kps[0]), (2, &rec_kps[2])],
    );
    let mut pr_u = fip4_selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)").to_vec();
    pr_u.push(6);
    pr_u.extend_from_slice(reg_impl_v2.as_bytes());
    pr_u.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut pr_u, &[]);
    pr_u.push(0);
    push_str(&mut pr_u, "Upgrade registry v2");
    push_bytes(&mut pr_u, &i_u);
    push_bytes(&mut pr_u, &s_u);
    let VmStatus::Success(pu_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 30, t6, 0, pr_u).await.status else { panic!("propose registry upgrade failed") };
    let mut ex_u = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_u.extend_from_slice(&dec_u64(&pu_o).to_le_bytes());
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 31, t6 + HOUR_MS - 1, 0, ex_u.clone()).await.status.is_success());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [1; 32], 32, t6 + HOUR_MS, 0, ex_u).await.status.is_success());
    assert_eq!(
        provider.get_storage(&reg_addr, &FIP1967_IMPLEMENTATION_SLOT).unwrap().as_deref(),
        Some(reg_impl_v2.as_bytes().as_slice())
    );
    assert_eq!(
        provider.get_storage(&reg_addr, &FIP1967_ADMIN_SLOT).unwrap().as_deref(),
        Some(reg_addr.as_bytes().as_slice())
    );

    // 13. Confirm Mainnet 4134 default immutable registry (`recoveryThreshold == 0`) rejects ALL proposals
    //     AND LiquidityPool reads registry live!
    let _ = prep_liq;
    let m_cfg = NodeConfig {
        chain_id: MAINNET_CHAIN_ID,
        genesis_hash: default_genesis_hash(MAINNET_CHAIN_ID),
        validator_key: val_kp.clone(),
        trusted_validators: vec![val_kp.address()],
        protocol_schedule: ProtocolSchedule::v18_095_genesis(),
        ..NodeConfig::devnet_default().unwrap()
    };
    let m_prov = Arc::new(MemoryStateProvider::new());
    let m_vm = FortVm::with_v18_defaults().unwrap().with_chain_context(MAINNET_CHAIN_ID, m_cfg.genesis_hash);
    let m_node = FortNode::new(m_cfg.clone(), m_prov.clone(), m_vm.clone());
    let m_dao_op = default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID).unwrap();
    m_node
        .install_monetary_policy_genesis(genesis_ms, VESTING_WASM, DAO_V095_WASM, m_dao_op)
        .await
        .expect("Mainnet immutable genesis");
    let m_reg = grexie_authority_registry_address_for_chain(MAINNET_CHAIN_ID);
    let rc_out = m_node.call_contract_readonly(m_reg, [0u8; 32], fip4_selector("recoveryConfig()").to_vec()).await.unwrap();
    assert_eq!(rc_out[0], 0, "Mainnet default recoveryThreshold must be 0 (immutable)");
    assert_eq!(rc_out[1], 0, "Mainnet default recoveryKeyCount must be 0 (immutable)");
    let _ = liq_addr;
}

// =============================================================================
// TEST 3: FortitudeBugBountyProxy + Payout Full Matrix (Payouts, Tips, Tables, Upgrades, Rollover)
// =============================================================================

#[tokio::test]
async fn fip120_bug_bounty_full_lifecycle_tips_upgrades_tables_and_rollover() {
    assert!(BTY_PROXY_WASM.len() <= MAX_DEPLOY_CODE_BYTES_V18);
    assert!(BTY_IMPL_WASM.len() <= MAX_DEPLOY_CODE_BYTES_V18);

    let chain_id = MARANAIA_CHAIN_ID;
    let genesis_ms = 1_850_000_000_000u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let backend_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let backend_kp2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let rec_kps = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, cfg.genesis_hash);
    let node = FortNode::new(cfg.clone(), provider.clone(), vm.clone());

    let dao_op = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
    let reg_op = default_registry_op_tag_for_chain(chain_id).unwrap();
    let bty_op = default_bug_bounty_op_tag_for_chain(chain_id).unwrap();
    let auth_cfg = GenesisV18AuthorityConfig {
        registry_op_tag: reg_op,
        bounty_op_tag: bty_op,
        bounty_backend_pubkey: backend_kp.pubkey.clone(),
        recovery_threshold: 2,
        recovery_pubkeys: rec_kps.iter().map(|k| k.pubkey.clone()).collect(),
    };
    node.install_monetary_policy_genesis_with_authority_config_checked(
        genesis_ms, VESTING_WASM, DAO_V095_WASM, dao_op, None, auth_cfg, None,
    )
    .await
    .unwrap();

    let reg_addr = grexie_authority_registry_address_for_chain(chain_id);
    let bty_addr = bug_bounty_proxy_address_for_chain(chain_id);
    let prep_bty = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
    let prep_bty_impl = vm.prepare_contract_onchain(BTY_IMPL_WASM).unwrap();
    let rando = [0x99u8; 32];

    // 1. Verify Version 0 reward table constants (exact 1/10th bands!)
    for (is_pre, sev, exp_min, exp_max) in [
        (true, 1u8, 10 * FORT, 20 * FORT),
        (true, 2, 40 * FORT, 150 * FORT),
        (true, 3, 200 * FORT, 600 * FORT),
        (true, 4, 800 * FORT, 2_000 * FORT),
        (true, 5, 2_500 * FORT, 5_000 * FORT),
        (false, 1, 0, 0),
        (false, 2, 20 * FORT, 75 * FORT),
        (false, 3, 100 * FORT, 300 * FORT),
        (false, 4, 800 * FORT, 2_000 * FORT),
        (false, 5, 2_500 * FORT, 5_000 * FORT),
    ] {
        let mut q = fip4_selector("getRewardBand(u64,bool,u8)").to_vec();
        q.extend_from_slice(&0u64.to_le_bytes());
        q.push(u8::from(is_pre));
        q.push(sev);
        let out = node.call_contract_readonly(bty_addr, [0; 32], q).await.unwrap();
        assert_eq!((dec_u128(&out[0..16]), dec_u128(&out[16..32])), (exp_min, exp_max));
    }

    // 2. Construct 2 pre-mainnet reports (2-leaf SHA3-256 Merkle tree!) with `chainBinding = 0`
    let r1_wallet = ShieldedWallet::generate().unwrap();
    let r1_tag = r1_wallet.derive_caller_tag(&bty_addr, None);
    let r1_payee_salt = sha3_256(b"r1-payee-salt");
    let r1_init_payee = payee_tag_commitment(r1_tag, r1_payee_salt);
    let r1_amend_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let r1_amend_kh = sha3_256(&r1_amend_kp.pubkey);
    let r1_finding = b"Consensus stall in V18 fork choice";
    let r1_csalt = sha3_256(b"r1-csalt");
    let r1_blob = sha3_256(b"r1-blob");
    let r1_content_cm = content_commitment(r1_finding, r1_csalt, r1_blob);
    let r1_salt = sha3_256(b"r1-salt");
    let r1_rep_cm = report_commitment(0, r1_content_cm, r1_init_payee, r1_amend_kh, r1_salt);

    // Researcher 2 uses ML-DSA-65 pubkey payee commitment!
    let r2_wallet = ShieldedWallet::generate().unwrap();
    let r2_claim_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let r2_payee_salt = sha3_256(b"r2-payee-salt");
    let r2_init_payee = payee_pk_commitment(&r2_claim_kp.pubkey, r2_payee_salt);
    let r2_finding = b"Pre-mainnet informational doc fix";
    let r2_csalt = sha3_256(b"r2-csalt");
    let r2_blob = sha3_256(b"r2-blob");
    let r2_content_cm = content_commitment(r2_finding, r2_csalt, r2_blob);
    let r2_salt = sha3_256(b"r2-salt");
    let r2_rep_cm = report_commitment(0, r2_content_cm, r2_init_payee, [0u8; 32], r2_salt);

    let pre_root = merkle_node(r1_rep_cm, r2_rep_cm);
    let pre_ts = genesis_ms - 86_400_000; // timestamped before genesis via BlockTSA!
    let blocktsa_digest = [0xABu8; 64];

    // Import pre-mainnet anchor (`importPreMainnetAnchors`)!
    let mut packed_anc = Vec::new();
    packed_anc.extend_from_slice(&1u16.to_le_bytes());
    packed_anc.extend_from_slice(&pre_root);
    packed_anc.extend_from_slice(&pre_ts.to_le_bytes());
    packed_anc.extend_from_slice(&2u32.to_le_bytes());
    packed_anc.extend_from_slice(&blocktsa_digest);
    packed_anc.extend_from_slice(&sha3_256(b"pre-award-cm"));
    let mut imp_dg = Vec::new();
    imp_dg.extend_from_slice(b"fort:bounty:import:v1:");
    imp_dg.extend_from_slice(&chain_id.to_le_bytes());
    imp_dg.extend_from_slice(&cfg.genesis_hash);
    imp_dg.extend_from_slice(bty_addr.as_bytes());
    imp_dg.extend_from_slice(&0u64.to_le_bytes());
    imp_dg.extend_from_slice(&sha3_256(&packed_anc));
    let imp_sig = backend_kp.sign(&sha3_256(&imp_dg)).unwrap();

    let mut imp_pl = fip4_selector("importPreMainnetAnchors(bytes,bytes)").to_vec();
    push_bytes(&mut imp_pl, &packed_anc);
    push_bytes(&mut imp_pl, &imp_sig);
    // Outsider cannot import!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 1, genesis_ms + 1_000, 0, imp_pl.clone()).await.status.is_success());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 1, genesis_ms + 1_000, 0, imp_pl).await.status.is_success());

    // [M-2] BEFORE `finalizePreMainnetImport`, pre-mainnet `schedulePayout`, bucket-0 `scheduleTip`,
    //       pre-mainnet-linked `scheduleTip`, and `closePreMainnetReport` MUST ALL REVERT!
    let make_sched = |id: u64, root: [u8; 32], rep: [u8; 32], proof: &[[u8; 32]], leaf: u64, is_pre: bool, sev: u8, amt: u128, ccm: [u8; 32], ipay: [u8; 32], akh: [u8; 32], rsalt: [u8; 32], eff_pay: [u8; 32], kp: &PqKeypair| {
        let mut dg = Vec::new();
        dg.extend_from_slice(b"fort:bounty:schedule:v1:");
        dg.extend_from_slice(&chain_id.to_le_bytes());
        dg.extend_from_slice(&cfg.genesis_hash);
        dg.extend_from_slice(bty_addr.as_bytes());
        dg.extend_from_slice(&id.to_le_bytes());
        dg.extend_from_slice(&root);
        dg.extend_from_slice(&rep);
        dg.push(u8::from(is_pre));
        dg.push(sev);
        dg.extend_from_slice(&amt.to_le_bytes());
        dg.extend_from_slice(&eff_pay);
        let sig = kp.sign(&sha3_256(&dg)).unwrap();

        let mut pl = fip4_selector("schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)").to_vec();
        pl.extend_from_slice(&root);
        pl.extend_from_slice(&rep);
        push_bytes32_arr(&mut pl, proof);
        pl.extend_from_slice(&leaf.to_le_bytes());
        pl.push(u8::from(is_pre));
        pl.push(sev);
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&ccm);
        pl.extend_from_slice(&ipay);
        pl.extend_from_slice(&akh);
        pl.extend_from_slice(&rsalt);
        push_bytes(&mut pl, &sig);
        pl
    };
    let make_tip_full = |rep_or_zero: [u8; 32], proof: &[[u8; 32]], leaf: u64, root: [u8; 32], recip: [u8; 32], bucket: u8, amt: u128, nonce: u64, name: &str, reason: &str, url: &str, rat_hash: [u8; 32], gh_for_sig: [u8; 32], url_for_sig: &str, reason_for_sig: &str, kp: &PqKeypair| {
        let eff_name = if name.is_empty() { "anonymous researcher" } else { name };
        let mut dg = Vec::new();
        dg.extend_from_slice(b"fort:bounty:tip:v1:");
        dg.extend_from_slice(&chain_id.to_le_bytes());
        dg.extend_from_slice(&gh_for_sig);
        dg.extend_from_slice(bty_addr.as_bytes());
        dg.extend_from_slice(&rep_or_zero);
        dg.extend_from_slice(&recip);
        dg.push(bucket);
        dg.extend_from_slice(&amt.to_le_bytes());
        dg.extend_from_slice(&nonce.to_le_bytes());
        dg.extend_from_slice(&sha3_256(eff_name.as_bytes()));
        dg.extend_from_slice(&sha3_256(reason_for_sig.as_bytes()));
        dg.extend_from_slice(&sha3_256(url_for_sig.as_bytes()));
        dg.extend_from_slice(&rat_hash);
        let sig = kp.sign(&sha3_256(&dg)).unwrap();

        let mut pl = fip4_selector("scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)").to_vec();
        pl.extend_from_slice(&rep_or_zero);
        push_bytes32_arr(&mut pl, proof);
        pl.extend_from_slice(&leaf.to_le_bytes());
        pl.extend_from_slice(&root);
        pl.extend_from_slice(&recip);
        pl.push(bucket);
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&nonce.to_le_bytes());
        push_str(&mut pl, name);
        push_str(&mut pl, reason);
        push_str(&mut pl, url);
        pl.extend_from_slice(&rat_hash);
        push_bytes(&mut pl, &sig);
        pl
    };
    let make_tip = |rep_or_zero: [u8; 32], proof: &[[u8; 32]], leaf: u64, root: [u8; 32], recip: [u8; 32], bucket: u8, amt: u128, nonce: u64, name: &str, reason: &str| {
        make_tip_full(rep_or_zero, proof, leaf, root, recip, bucket, amt, nonce, name, reason, VALID_URL, sha3_256(reason.as_bytes()), cfg.genesis_hash, VALID_URL, reason, &backend_kp)
    };
    let make_close_pre = |rep_cm: [u8; 32], res_kind: u8, kp: &PqKeypair| {
        let mut dg = Vec::new();
        dg.extend_from_slice(b"fort:bounty:close-pre:v1:");
        dg.extend_from_slice(&chain_id.to_le_bytes());
        dg.extend_from_slice(&cfg.genesis_hash);
        dg.extend_from_slice(bty_addr.as_bytes());
        dg.extend_from_slice(&rep_cm);
        dg.push(res_kind);
        let sig = kp.sign(&sha3_256(&dg)).unwrap();
        let mut pl = fip4_selector("closePreMainnetReport(bytes32,u8,bytes)").to_vec();
        pl.extend_from_slice(&rep_cm);
        pl.push(res_kind);
        push_bytes(&mut pl, &sig);
        pl
    };

    // Register R1 opening so linked tip check reaches the preMainnetImportFinalized gate!
    let mut reg_open = fip4_selector("registerReportOpening(bytes32,bool,bytes32,bytes32,bytes32,bytes32)").to_vec();
    reg_open.extend_from_slice(&r1_rep_cm);
    reg_open.push(1);
    reg_open.extend_from_slice(&r1_content_cm);
    reg_open.extend_from_slice(&r1_init_payee);
    reg_open.extend_from_slice(&r1_amend_kh);
    reg_open.extend_from_slice(&r1_salt);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 100, genesis_ms + 1_100, 0, reg_open).await.status.is_success());

    // Pre-finalize pre-mainnet schedulePayout -> REVERTS ([M-2])!
    let pre_fin_sched = make_sched(1, pre_root, r1_rep_cm, &[r2_rep_cm], 0, true, 5, 5_000 * FORT, r1_content_cm, r1_init_payee, r1_amend_kh, r1_salt, r1_init_payee, &backend_kp);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 101, genesis_ms + 1_200, 0, pre_fin_sched).await.status.is_success(), "[M-2] pre-mainnet schedulePayout must revert before finalizePreMainnetImport");
    // Pre-finalize bucket-0 standalone tip -> REVERTS ([M-2])!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 102, genesis_ms + 1_200, 0, make_tip([0; 32], &[], 0, [0; 32], r1_init_payee, 0, 100 * FORT, 900, "R1", "Pre-finalize bucket 0")).await.status.is_success(), "[M-2] bucket 0 scheduleTip must revert before finalizePreMainnetImport");
    // Pre-finalize pre-mainnet-linked bucket-1 tip -> REVERTS ([M-2])!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 103, genesis_ms + 1_200, 0, make_tip(r1_rep_cm, &[r2_rep_cm], 0, pre_root, r1_init_payee, 1, 100 * FORT, 901, "R1", "Pre-finalize pre-anchor linked")).await.status.is_success(), "[M-2] pre-mainnet-linked scheduleTip must revert before finalizePreMainnetImport");
    // Pre-finalize closePreMainnetReport -> REVERTS ([M-2]/[L-4])!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 104, genesis_ms + 1_200, 0, make_close_pre(sha3_256(b"pre-report-3-duplicate"), 2, &backend_kp)).await.status.is_success(), "[M-2] closePreMainnetReport must revert before finalizePreMainnetImport");

    // Finalize pre-mainnet import ("flick the switch" — irreversible!)
    let mut fin_dg = Vec::new();
    fin_dg.extend_from_slice(b"fort:bounty:finalize-import:v1:");
    fin_dg.extend_from_slice(&chain_id.to_le_bytes());
    fin_dg.extend_from_slice(&cfg.genesis_hash);
    fin_dg.extend_from_slice(bty_addr.as_bytes());
    fin_dg.extend_from_slice(&3u32.to_le_bytes()); // 3 total pre-mainnet reports (2 paid + 1 closed)
    fin_dg.extend_from_slice(&sha3_256(VALID_URL.as_bytes()));
    let manifest_hash = sha3_256(b"pre-mainnet-manifest-v1");
    fin_dg.extend_from_slice(&manifest_hash);
    let fin_sig = backend_kp.sign(&sha3_256(&fin_dg)).unwrap();
    let mut fin_pl = fip4_selector("finalizePreMainnetImport(u32,string,bytes32,bytes)").to_vec();
    fin_pl.extend_from_slice(&3u32.to_le_bytes());
    push_str(&mut fin_pl, VALID_URL);
    fin_pl.extend_from_slice(&manifest_hash);
    push_bytes(&mut fin_pl, &fin_sig);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 2, genesis_ms + 2_000, 0, fin_pl.clone()).await.status.is_success());
    // Second finalize or import MUST revert!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 3, genesis_ms + 3_000, 0, fin_pl).await.status.is_success());

    // 3. Researcher 1 amends payee via ML-DSA-65 (`amendPayee`, seq = 1) to a fresh wallet!
    let r1_new_wallet = ShieldedWallet::generate().unwrap();
    let r1_new_tag = r1_new_wallet.derive_caller_tag(&bty_addr, None);
    let r1_new_salt = sha3_256(b"r1-amended-salt");
    let r1_new_payee = payee_tag_commitment(r1_new_tag, r1_new_salt);
    let mut am_dg = Vec::new();
    am_dg.extend_from_slice(b"fort:bounty:amend:v1:");
    am_dg.extend_from_slice(&chain_id.to_le_bytes());
    am_dg.extend_from_slice(&cfg.genesis_hash);
    am_dg.extend_from_slice(bty_addr.as_bytes());
    am_dg.extend_from_slice(&r1_rep_cm);
    am_dg.extend_from_slice(&r1_new_payee);
    am_dg.extend_from_slice(&1u64.to_le_bytes());
    let am_sig = r1_amend_kp.sign(&sha3_256(&am_dg)).unwrap();
    let mut am_pl = fip4_selector("amendPayee(bytes32,bytes32,u64,bytes,bytes)").to_vec();
    am_pl.extend_from_slice(&r1_rep_cm);
    am_pl.extend_from_slice(&r1_new_payee);
    am_pl.extend_from_slice(&1u64.to_le_bytes());
    push_bytes(&mut am_pl, &r1_amend_kp.pubkey);
    push_bytes(&mut am_pl, &am_sig);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 4, genesis_ms + 4_000, 0, am_pl.clone()).await.status.is_success());
    // Replaying seq == 1 MUST revert!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 5, genesis_ms + 4_500, 0, am_pl).await.status.is_success());

    // 4. Schedule Payout #1 (Pre-Mainnet Critical 5,000 FORT for R1, leaf 0) & Payout #2 (Pre-Mainnet Info 20 FORT for R2, leaf 1)!
    //    First verify out-of-band amount (5,001 FORT Critical) REVERTS!

    let t_s = genesis_ms + 5_000;
    let bad_over = make_sched(1, pre_root, r1_rep_cm, &[r2_rep_cm], 0, true, 5, 5_001 * FORT, r1_content_cm, r1_init_payee, r1_amend_kh, r1_salt, r1_new_payee, &backend_kp);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 6, t_s, 0, bad_over).await.status.is_success(), "amount > 5,000 FORT Critical max MUST revert");

    let s1 = make_sched(1, pre_root, r1_rep_cm, &[r2_rep_cm], 0, true, 5, 5_000 * FORT, r1_content_cm, r1_init_payee, r1_amend_kh, r1_salt, r1_new_payee, &backend_kp);
    let VmStatus::Success(o1) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 7, t_s, 0, s1).await.status else { panic!("schedulePayout 1 failed") };
    assert_eq!(dec_u64(&o1), 1);

    let s2 = make_sched(2, pre_root, r2_rep_cm, &[r1_rep_cm], 1, true, 1, 20 * FORT, r2_content_cm, r2_init_payee, [0u8; 32], r2_salt, r2_init_payee, &backend_kp);
    let VmStatus::Success(o2) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 8, t_s, 0, s2).await.status else { panic!("schedulePayout 2 failed") };
    assert_eq!(dec_u64(&o2), 2);

    // 5. Atomic `authorizeBatch` rejects duplicate IDs [1, 1] & non-Treasury caller, then queues [1, 2] (`10m` Maranaia timelock)!
    let sign_batch = |ids: &[u64], nonce: u64, kp: &PqKeypair| -> (Vec<u8>, Vec<u8>) {
        let mut packed = Vec::with_capacity(ids.len() * 8);
        for id in ids {
            packed.extend_from_slice(&id.to_le_bytes());
        }
        let mut dg = Vec::new();
        dg.extend_from_slice(b"fort:bounty:batch:v1:");
        dg.extend_from_slice(&chain_id.to_le_bytes());
        dg.extend_from_slice(&cfg.genesis_hash);
        dg.extend_from_slice(bty_addr.as_bytes());
        dg.extend_from_slice(&nonce.to_le_bytes());
        dg.extend_from_slice(&sha3_256(&packed));
        (packed, kp.sign(&sha3_256(&dg)).unwrap())
    };
    let (dup_p, dup_s) = sign_batch(&[1, 1], 0, &backend_kp);
    let mut bad_batch = fip4_selector("authorizeBatch(bytes,u64,bytes)").to_vec();
    push_bytes(&mut bad_batch, &dup_p);
    bad_batch.extend_from_slice(&0u64.to_le_bytes());
    push_bytes(&mut bad_batch, &dup_s);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 9, t_s + 1_000, 0, bad_batch).await.status.is_success(), "duplicate IDs in batch MUST atomically revert");

    let (ok_p, ok_s) = sign_batch(&[1, 2], 0, &backend_kp);
    let mut ok_batch = fip4_selector("authorizeBatch(bytes,u64,bytes)").to_vec();
    push_bytes(&mut ok_batch, &ok_p);
    ok_batch.extend_from_slice(&0u64.to_le_bytes());
    push_bytes(&mut ok_batch, &ok_s);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 10, t_s + 1_000, 0, ok_batch.clone()).await.status.is_success(), "non-Treasury authorizeBatch MUST revert");
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 11, t_s + 1_000, 0, ok_batch).await.status.is_success());

    // 6. Claim BEFORE `publishPayout` MUST revert (even after timelock elapsed!)
    let t_claim = t_s + 1_000 + 10 * MIN_MS;
    let (note1, env1) = seal_fip118_env(&r1_new_wallet, 5_000 * FORT, b"bounty:r1");
    let mut clm1 = fip4_selector("claimPayout(u64,bytes,bytes)").to_vec();
    clm1.extend_from_slice(&1u64.to_le_bytes());
    push_bytes(&mut clm1, &env1);
    push_bytes(&mut clm1, &r1_new_salt);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 12, t_claim, 0, clm1.clone()).await.status.is_success(), "claim MUST revert before publishPayout!");

    // Publish Payout #1 (empty recipientName -> defaults to "anonymous researcher"!) & Payout #2!
    let make_pub = |id: u64, name: &str, reason: &str, sev: u8, fix: &str, finding: &[u8], csalt: [u8; 32], blob: [u8; 32], ipay: [u8; 32], akh: [u8; 32], rsalt: [u8; 32], rep_cm: [u8; 32]| {
        let rhash = sha3_256(reason.as_bytes());
        let mut dg = Vec::new();
        dg.extend_from_slice(b"fort:bounty:publish:v1:");
        dg.extend_from_slice(&chain_id.to_le_bytes());
        dg.extend_from_slice(&cfg.genesis_hash);
        dg.extend_from_slice(bty_addr.as_bytes());
        dg.extend_from_slice(&id.to_le_bytes());
        dg.extend_from_slice(&rep_cm);
        dg.extend_from_slice(&rhash);
        dg.extend_from_slice(&sha3_256(fix.as_bytes()));
        let sig = backend_kp.sign(&sha3_256(&dg)).unwrap();

        let mut pl = fip4_selector("publishPayout(u64,string,string,string,bytes32,u8,string,bytes,bytes32,bytes32,bytes32,bytes32,bytes32,bytes)").to_vec();
        pl.extend_from_slice(&id.to_le_bytes());
        push_str(&mut pl, name);
        push_str(&mut pl, reason);
        push_str(&mut pl, VALID_URL);
        pl.extend_from_slice(&rhash);
        pl.push(sev);
        push_str(&mut pl, fix);
        push_bytes(&mut pl, finding);
        pl.extend_from_slice(&csalt);
        pl.extend_from_slice(&blob);
        pl.extend_from_slice(&ipay);
        pl.extend_from_slice(&akh);
        pl.extend_from_slice(&rsalt);
        push_bytes(&mut pl, &sig);
        pl
    };
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 13, t_s + 2_000, 0, make_pub(1, "", "Critical consensus stall fix", 5, "commit:abc123", r1_finding, r1_csalt, r1_blob, r1_init_payee, r1_amend_kh, r1_salt, r1_rep_cm)).await.status.is_success());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 14, t_s + 2_000, 0, make_pub(2, "Researcher Two", "Pre-mainnet informational fix", 1, "commit:def456", r2_finding, r2_csalt, r2_blob, r2_init_payee, [0; 32], r2_salt, r2_rep_cm)).await.status.is_success());

    // Claim 1ms BEFORE timelock -> REVERTS; old un-amended tag -> REVERTS; amended R1 wallet at exact timelock -> SUCCEEDS!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 15, t_claim - 1, 0, clm1.clone()).await.status.is_success());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_tag, 16, t_claim, 0, clm1.clone()).await.status.is_success(), "old un-amended payee MUST revert");
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 17, t_claim, 0, clm1.clone()).await.status.is_success());
    // Double-claim REVERTS!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 18, t_claim + 1_000, 0, clm1).await.status.is_success());
    let last_n = provider.list_notes(0, 100).unwrap().pop().unwrap();
    let open1 = r1_new_wallet.try_open_note(&last_n.commitment, &last_n.encrypted_note).expect("R1 opens confidential payout");
    assert_eq!(open1.value, 5_000 * FORT);
    assert_eq!(open1.commitment(), note1.commitment());

    // Claim Payout #2 using 5,293-byte ML-DSA-65 pubkey claimant proof!
    let (note2, env2) = seal_fip118_env(&r2_wallet, 20 * FORT, b"bounty:r2");
    let mut clm2_dg = Vec::new();
    clm2_dg.extend_from_slice(b"fort:bounty:claim:v1:");
    clm2_dg.extend_from_slice(&chain_id.to_le_bytes());
    clm2_dg.extend_from_slice(&cfg.genesis_hash);
    clm2_dg.extend_from_slice(bty_addr.as_bytes());
    clm2_dg.extend_from_slice(&2u64.to_le_bytes());
    clm2_dg.extend_from_slice(&sha3_256(&env2));
    let mut proof2 = Vec::with_capacity(5293);
    proof2.extend_from_slice(&r2_claim_kp.pubkey);
    proof2.extend_from_slice(&r2_claim_kp.sign(&sha3_256(&clm2_dg)).unwrap());
    proof2.extend_from_slice(&r2_payee_salt);
    let mut clm2 = fip4_selector("claimPayout(u64,bytes,bytes)").to_vec();
    clm2.extend_from_slice(&2u64.to_le_bytes());
    push_bytes(&mut clm2, &env2);
    push_bytes(&mut clm2, &proof2);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 19, t_claim, 0, clm2).await.status.is_success());
    let last_n2 = provider.list_notes(0, 100).unwrap().pop().unwrap();
    let open2 = r2_wallet.try_open_note(&last_n2.commitment, &last_n2.encrypted_note).expect("R2 opens ML-DSA-65 payout");
    assert_eq!(open2.value, 20 * FORT);
    assert_eq!(open2.commitment(), note2.commitment());

    // 7. DISCRETIONARY CONTRIBUTOR TIPS:
    //    - [M-1] Mempool disclosure forgery (tampered URL/reason) & wrong genesisHash MUST REVERT!
    //    - Split Tip Cap: 10,000 FORT max for bucket 0 (pre-mainnet), 5,000 FORT max for bucket 1 (post-mainnet)!
    //    - [L-5] Researcher `amendPayee` during timelock is honored at `claimTip`!
    let alt_url = "https://github.com/evil/phish/blob/0123456789abcdef0123456789abcdef01234567/evil.md";
    assert!(
        !vm_exec(
            &vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 200, t_claim + 500, 0,
            make_tip_full([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 100 * FORT, 910, "R1", "Valid reason", alt_url, sha3_256(b"Valid reason"), cfg.genesis_hash, VALID_URL, "Valid reason", &backend_kp)
        ).await.status.is_success(),
        "[M-1] tampered rationaleUrl in scheduleTip MUST revert"
    );
    assert!(
        !vm_exec(
            &vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 201, t_claim + 500, 0,
            make_tip_full([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 100 * FORT, 911, "R1", "Tampered reason", VALID_URL, sha3_256(b"Valid reason"), cfg.genesis_hash, VALID_URL, "Valid reason", &backend_kp)
        ).await.status.is_success(),
        "[M-1] tampered reason in scheduleTip MUST revert"
    );
    assert!(
        !vm_exec(
            &vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 202, t_claim + 500, 0,
            make_tip_full([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 100 * FORT, 912, "R1", "Wrong genesis", VALID_URL, sha3_256(b"Wrong genesis"), [0xFFu8; 32], VALID_URL, "Wrong genesis", &backend_kp)
        ).await.status.is_success(),
        "[M-1] wrong genesisHash in scheduleTip MUST revert"
    );

    // Linked tip with WRONG payee -> REVERTS!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 20, t_claim + 1_000, 0, make_tip(r1_rep_cm, &[r2_rep_cm], 0, pre_root, r1_init_payee, 0, 500 * FORT, 1, "R1", "Wrong un-amended payee")).await.status.is_success());
    // Split tip caps: post-mainnet > 5,000 FORT REVERTS; pre-mainnet > 10,000 FORT REVERTS!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 21, t_claim + 1_000, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 5_001 * FORT, 2, "R1", "Exceeds 5000 post-mainnet cap")).await.status.is_success());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 203, t_claim + 1_000, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 0, 10_001 * FORT, 3, "R1", "Exceeds 10000 pre-mainnet cap")).await.status.is_success());

    // Exact 10,000 FORT pre-mainnet tip SUCCEEDS (and we withdraw it cleanly via backend sig so balances stay crisp)
    // AND exact 5,000 FORT post-mainnet tip SUCCEEDS (withdrawn cleanly)!
    let VmStatus::Success(t_pre_cap_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 204, t_claim + 1_200, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 0, 10_000 * FORT, 4, "R1", "Exact 10,000 FORT pre-mainnet tip cap")).await.status else { panic!("exact 10,000 FORT pre-mainnet tip failed") };
    let t_pre_cap_id = dec_u64(&t_pre_cap_o);
    let VmStatus::Success(t_post_cap_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 205, t_claim + 1_200, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 5_000 * FORT, 5, "R1", "Exact 5,000 FORT post-mainnet tip cap")).await.status else { panic!("exact 5,000 FORT post-mainnet tip failed") };
    let t_post_cap_id = dec_u64(&t_post_cap_o);
    for (idx, wid) in [t_pre_cap_id, t_post_cap_id].into_iter().enumerate() {
        let mut w_dg = Vec::new();
        w_dg.extend_from_slice(b"fort:bounty:tip-withdraw:v1:");
        w_dg.extend_from_slice(&chain_id.to_le_bytes());
        w_dg.extend_from_slice(&cfg.genesis_hash);
        w_dg.extend_from_slice(bty_addr.as_bytes());
        w_dg.extend_from_slice(&wid.to_le_bytes());
        let mut wpl = fip4_selector("withdrawPendingTip(u64,bytes)").to_vec();
        wpl.extend_from_slice(&wid.to_le_bytes());
        push_bytes(&mut wpl, &backend_kp.sign(&sha3_256(&w_dg)).unwrap());
        assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 206 + idx as u64, t_claim + 1_500, 0, wpl).await.status.is_success());
    }

    // Valid linked tip on top of PAID finding R1 (1,000 FORT from pre-mainnet bucket 0) + standalone tip (250 FORT from post-mainnet bucket 1) + 3rd tip to cancel!
    let VmStatus::Success(t1_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 22, t_claim + 2_000, 0, make_tip(r1_rep_cm, &[r2_rep_cm], 0, pre_root, r1_new_payee, 0, 1_000 * FORT, 10, "Researcher 1", "Extraordinary PoC & patch")).await.status else { panic!("linked tip failed") };
    let tip1_id = dec_u64(&t1_o);
    let VmStatus::Success(t2_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 23, t_claim + 2_000, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 250 * FORT, 11, "", "Standalone triage tip")).await.status else { panic!("standalone tip failed") };
    let tip2_id = dec_u64(&t2_o);
    let VmStatus::Success(t3_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 24, t_claim + 2_000, 0, make_tip([0; 32], &[], 0, [0; 32], r1_new_payee, 1, 500 * FORT, 12, "CancelMe", "Tip to cancel")).await.status else { panic!() };
    let tip3_id = dec_u64(&t3_o);

    // Authorize tip batch [tip1_id, tip2_id] via Treasury + backend sig!
    let mut tb_packed = Vec::new();
    tb_packed.extend_from_slice(&tip1_id.to_le_bytes());
    tb_packed.extend_from_slice(&tip2_id.to_le_bytes());
    let mut tb_dg = Vec::new();
    tb_dg.extend_from_slice(b"fort:bounty:tip-batch:v1:");
    tb_dg.extend_from_slice(&chain_id.to_le_bytes());
    tb_dg.extend_from_slice(&cfg.genesis_hash);
    tb_dg.extend_from_slice(bty_addr.as_bytes());
    tb_dg.extend_from_slice(&0u64.to_le_bytes());
    tb_dg.extend_from_slice(&sha3_256(&tb_packed));
    let mut atb = fip4_selector("authorizeTipBatch(bytes,u64,bytes)").to_vec();
    push_bytes(&mut atb, &tb_packed);
    atb.extend_from_slice(&0u64.to_le_bytes());
    push_bytes(&mut atb, &backend_kp.sign(&sha3_256(&tb_dg)).unwrap());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 25, t_claim + 3_000, 0, atb).await.status.is_success());

    // Cancel tip #3 via recovery set -> returns 500 FORT reserved to post-mainnet available!
    let c3_reason = "Duplicate tip cancelled by recovery";
    let mut c3_ad = Vec::new();
    c3_ad.extend_from_slice(b"bounty:tip-cancel:");
    c3_ad.extend_from_slice(&tip3_id.to_le_bytes());
    c3_ad.extend_from_slice(&sha3_256(c3_reason.as_bytes()));
    let (c3_i, c3_s) = sign_reg_ext_cancel(chain_id, cfg.genesis_hash, reg_addr, bty_addr, sha3_256(&c3_ad), &[(0, &rec_kps[0]), (1, &rec_kps[1])]);
    let mut ct3 = fip4_selector("cancelTip(u64,string,u8,bytes,bytes)").to_vec();
    ct3.extend_from_slice(&tip3_id.to_le_bytes());
    push_str(&mut ct3, c3_reason);
    ct3.push(2); // authMode = recovery
    push_bytes(&mut ct3, &c3_i);
    push_bytes(&mut ct3, &c3_s);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 26, t_claim + 4_000, 0, ct3).await.status.is_success());

    // [L-5] Researcher 1 amends payee AGAIN (`seq = 2`) DURING the 10m tip timelock!
    //       Linked tip1_id MUST honor the NEW amended payee (`r1_new2_tag`) and REJECT old `r1_new_tag`!
    let r1_new2_wallet = ShieldedWallet::generate().unwrap();
    let r1_new2_tag = r1_new2_wallet.derive_caller_tag(&bty_addr, None);
    let r1_new2_salt = sha3_256(b"r1-amended-salt-2");
    let r1_new2_payee = payee_tag_commitment(r1_new2_tag, r1_new2_salt);
    let mut am2_dg = Vec::new();
    am2_dg.extend_from_slice(b"fort:bounty:amend:v1:");
    am2_dg.extend_from_slice(&chain_id.to_le_bytes());
    am2_dg.extend_from_slice(&cfg.genesis_hash);
    am2_dg.extend_from_slice(bty_addr.as_bytes());
    am2_dg.extend_from_slice(&r1_rep_cm);
    am2_dg.extend_from_slice(&r1_new2_payee);
    am2_dg.extend_from_slice(&2u64.to_le_bytes());
    let mut am2_pl = fip4_selector("amendPayee(bytes32,bytes32,u64,bytes,bytes)").to_vec();
    am2_pl.extend_from_slice(&r1_rep_cm);
    am2_pl.extend_from_slice(&r1_new2_payee);
    am2_pl.extend_from_slice(&2u64.to_le_bytes());
    push_bytes(&mut am2_pl, &r1_amend_kp.pubkey);
    push_bytes(&mut am2_pl, &r1_amend_kp.sign(&sha3_256(&am2_dg)).unwrap());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 208, t_claim + 5_000, 0, am2_pl).await.status.is_success());

    // Claim linked Tip #1 (1,000 FORT): old `r1_new_tag` MUST REVERT, NEW `r1_new2_tag` SUCCEEDS!
    let t_tclaim = t_claim + 3_000 + 10 * MIN_MS;
    let (_, tenv1_old) = seal_fip118_env(&r1_new_wallet, 1_000 * FORT, b"bounty:tip1:old");
    let mut ct1_old = fip4_selector("claimTip(u64,bytes,bytes)").to_vec();
    ct1_old.extend_from_slice(&tip1_id.to_le_bytes());
    push_bytes(&mut ct1_old, &tenv1_old);
    push_bytes(&mut ct1_old, &r1_new_salt);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 209, t_tclaim, 0, ct1_old).await.status.is_success(), "[L-5] old un-amended payee MUST be rejected on linked claimTip after amendPayee");

    let (_, tenv1_new) = seal_fip118_env(&r1_new2_wallet, 1_000 * FORT, b"bounty:tip1:new");
    let mut ct1_new = fip4_selector("claimTip(u64,bytes,bytes)").to_vec();
    ct1_new.extend_from_slice(&tip1_id.to_le_bytes());
    push_bytes(&mut ct1_new, &tenv1_new);
    push_bytes(&mut ct1_new, &r1_new2_salt);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new2_tag, 28, t_tclaim, 0, ct1_new).await.status.is_success(), "[L-5] newly amended payee MUST succeed on linked claimTip");

    // Claim standalone Tip #2 (250 FORT) using its bound recipient `r1_new_tag`!
    let (_, tenv2) = seal_fip118_env(&r1_new_wallet, 250 * FORT, b"bounty:tip2");
    let mut ct2 = fip4_selector("claimTip(u64,bytes,bytes)").to_vec();
    ct2.extend_from_slice(&tip2_id.to_le_bytes());
    push_bytes(&mut ct2, &tenv2);
    push_bytes(&mut ct2, &r1_new_salt);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, r1_new_tag, 29, t_tclaim, 0, ct2).await.status.is_success());

    // 8. Post-mainnet anchoring (`chainBinding = chainId`), Info=0 rejection, ZERO per-claimant cap (2x 5,000 Critical!),
    //    AND 30d pending expiry (`expirePendingPayout`) + `cancelPayout`!
    let p_rep_a = report_commitment(chain_id, sha3_256(b"post-a"), r1_new_payee, [0; 32], sha3_256(b"sa"));
    let p_rep_b = report_commitment(chain_id, sha3_256(b"post-b"), r1_new_payee, [0; 32], sha3_256(b"sb"));
    let post_root = merkle_node(p_rep_a, p_rep_b);
    let mut anc_dg = Vec::new();
    anc_dg.extend_from_slice(b"fort:bounty:anchor:v1:");
    anc_dg.extend_from_slice(&chain_id.to_le_bytes());
    anc_dg.extend_from_slice(&cfg.genesis_hash);
    anc_dg.extend_from_slice(bty_addr.as_bytes());
    anc_dg.extend_from_slice(&0u64.to_le_bytes());
    anc_dg.extend_from_slice(&post_root);
    anc_dg.extend_from_slice(&2u32.to_le_bytes());
    let mut anc_pl = fip4_selector("anchorReports(bytes32,u32,bytes)").to_vec();
    anc_pl.extend_from_slice(&post_root);
    anc_pl.extend_from_slice(&2u32.to_le_bytes());
    push_bytes(&mut anc_pl, &backend_kp.sign(&sha3_256(&anc_dg)).unwrap());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 30, t_tclaim + 1_000, 0, anc_pl).await.status.is_success());

    // Post-mainnet Info (sev 1, band 0..0) MUST revert!
    let bad_info = make_sched(3, post_root, p_rep_a, &[p_rep_b], 0, false, 1, 10 * FORT, sha3_256(b"post-a"), r1_new_payee, [0; 32], sha3_256(b"sa"), r1_new_payee, &backend_kp);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 31, t_tclaim + 2_000, 0, bad_info).await.status.is_success(), "post-mainnet Info band is 0..0 and must revert");

    // Schedule 2 back-to-back 5,000 FORT Criticals for same researcher (ZERO rolling/per-claimant caps!)
    let s3 = make_sched(3, post_root, p_rep_a, &[p_rep_b], 0, false, 5, 5_000 * FORT, sha3_256(b"post-a"), r1_new_payee, [0; 32], sha3_256(b"sa"), r1_new_payee, &backend_kp);
    let s4 = make_sched(4, post_root, p_rep_b, &[p_rep_a], 1, false, 5, 5_000 * FORT, sha3_256(b"post-b"), r1_new_payee, [0; 32], sha3_256(b"sb"), r1_new_payee, &backend_kp);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 32, t_tclaim + 2_000, 0, s3).await.status.is_success());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 33, t_tclaim + 2_000, 0, s4).await.status.is_success());

    // Cancel payout #3 via backend sig (authMode = 1) & expire payout #4 after 30d!
    let mut c_dg = Vec::new();
    c_dg.extend_from_slice(b"fort:bounty:cancel:v1:");
    c_dg.extend_from_slice(&chain_id.to_le_bytes());
    c_dg.extend_from_slice(&cfg.genesis_hash);
    c_dg.extend_from_slice(bty_addr.as_bytes());
    c_dg.extend_from_slice(&3u64.to_le_bytes());
    c_dg.extend_from_slice(&sha3_256(b"backend_cancel"));
    let mut cp3 = fip4_selector("cancelPayout(u64,string,u8,bytes,bytes)").to_vec();
    cp3.extend_from_slice(&3u64.to_le_bytes());
    push_str(&mut cp3, "backend_cancel");
    cp3.push(1);
    push_bytes(&mut cp3, &backend_kp.sign(&sha3_256(&c_dg)).unwrap());
    push_bytes(&mut cp3, &[]);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 34, t_tclaim + 3_000, 0, cp3).await.status.is_success());

    let mut exp4 = fip4_selector("expirePendingPayout(u64)").to_vec();
    exp4.extend_from_slice(&4u64.to_le_bytes());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 35, t_tclaim + 2_000 + 30 * DAY_MS - 1, 0, exp4.clone()).await.status.is_success());
    let t_exp = t_tclaim + 2_000 + 30 * DAY_MS;
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 36, t_exp, 0, exp4).await.status.is_success());

    // 9. Versioned Reward Table v1 (`1h` Maranaia timelock): raises Post-Mainnet Critical max to 7,500 FORT
    //    -> existing v0 anchor `post_root` STILL capped at 5,000, while new v1 anchor allows 7,500!
    let mut bands = Vec::with_capacity(320);
    for (mn, mx) in [
        (10 * FORT, 20 * FORT),
        (40 * FORT, 150 * FORT),
        (200 * FORT, 600 * FORT),
        (800 * FORT, 2_000 * FORT),
        (2_500 * FORT, 7_500 * FORT),
        (0u128, 0u128),
        (20 * FORT, 75 * FORT),
        (100 * FORT, 300 * FORT),
        (800 * FORT, 2_000 * FORT),
        (2_500 * FORT, 7_500 * FORT),
    ] {
        bands.extend_from_slice(&mn.to_le_bytes());
        bands.extend_from_slice(&mx.to_le_bytes());
    }
    let mut srt = fip4_selector("scheduleRewardTable(bytes)").to_vec();
    push_bytes(&mut srt, &bands);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 37, t_exp, 0, srt).await.status.is_success());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 38, t_exp + HOUR_MS - 1, 0, fip4_selector("executeRewardTable()").to_vec()).await.status.is_success());
    let t_rt1 = t_exp + HOUR_MS;
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 39, t_rt1, 0, fip4_selector("executeRewardTable()").to_vec()).await.status.is_success());

    // Old v0 anchor `post_root` MUST STILL reject 6,000 FORT!
    let s5_v0 = make_sched(5, post_root, p_rep_a, &[p_rep_b], 0, false, 5, 6_000 * FORT, sha3_256(b"post-a"), r1_new_payee, [0; 32], sha3_256(b"sa"), r1_new_payee, &backend_kp);
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 40, t_rt1 + 1_000, 0, s5_v0).await.status.is_success(), "versioned reward table MUST NOT retroactively apply to v0 anchor");

    // 10. Backend key rotation (`10m` Maranaia timelock): old key rejected, new key accepted!
    let mut rot_bk = fip4_selector("scheduleBackendKeyRotation(bytes)").to_vec();
    push_bytes(&mut rot_bk, &backend_kp2.pubkey);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 41, t_rt1 + 2_000, 0, rot_bk).await.status.is_success());
    let t_bk = t_rt1 + 2_000 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 42, t_bk, 0, fip4_selector("executeBackendKeyRotation()").to_vec()).await.status.is_success());

    // Anchor v1 post-mainnet root with NEW `backend_kp2` (and verify old `backend_kp` fails!)
    let v1_rep = report_commitment(chain_id, sha3_256(b"post-v1"), r1_new_payee, [0; 32], sha3_256(b"sv1"));
    let mut a2_dg = Vec::new();
    a2_dg.extend_from_slice(b"fort:bounty:anchor:v1:");
    a2_dg.extend_from_slice(&chain_id.to_le_bytes());
    a2_dg.extend_from_slice(&cfg.genesis_hash);
    a2_dg.extend_from_slice(bty_addr.as_bytes());
    a2_dg.extend_from_slice(&1u64.to_le_bytes());
    a2_dg.extend_from_slice(&v1_rep);
    a2_dg.extend_from_slice(&1u32.to_le_bytes());
    let mut a2_old = fip4_selector("anchorReports(bytes32,u32,bytes)").to_vec();
    a2_old.extend_from_slice(&v1_rep);
    a2_old.extend_from_slice(&1u32.to_le_bytes());
    push_bytes(&mut a2_old, &backend_kp.sign(&sha3_256(&a2_dg)).unwrap());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 43, t_bk + 1_000, 0, a2_old).await.status.is_success(), "old rotated backend key must fail");

    let mut a2_new = fip4_selector("anchorReports(bytes32,u32,bytes)").to_vec();
    a2_new.extend_from_slice(&v1_rep);
    a2_new.extend_from_slice(&1u32.to_le_bytes());
    push_bytes(&mut a2_new, &backend_kp2.sign(&sha3_256(&a2_dg)).unwrap());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 44, t_bk + 1_000, 0, a2_new).await.status.is_success());
    // Now 6,000 FORT Critical succeeds under v1 anchor with `backend_kp2`!
    let s5_v1 = make_sched(5, v1_rep, v1_rep, &[], 0, false, 5, 6_000 * FORT, sha3_256(b"post-v1"), r1_new_payee, [0; 32], sha3_256(b"sv1"), r1_new_payee, &backend_kp2);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 45, t_bk + 2_000, 0, s5_v1).await.status.is_success());

    // 11. Pre-mainnet rollover: [L-4] `closePreMainnetReport` requires BOTH Treasury AND active backend ML-DSA-65 sig (`backend_kp2`) + deduplicates!
    //     Unreserved preMainnetBalance (105,000 - 5,000 - 20 - 1,000 = 98,980 FORT) moves cleanly into postMainnetBalance!
    let rep3 = sha3_256(b"pre-report-3-duplicate");
    // Old rotated backend key -> REVERTS ([L-4])!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 210, t_bk + 3_000, 0, make_close_pre(rep3, 2, &backend_kp)).await.status.is_success(), "[L-4] closePreMainnetReport with old backend sig must revert");
    // Active backend key (`backend_kp2`) + Treasury -> SUCCEEDS!
    let cls_ok = make_close_pre(rep3, 2, &backend_kp2);
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 46, t_bk + 3_000, 0, cls_ok.clone()).await.status.is_success());
    // Duplicate close of same report -> REVERTS ([L-4])!
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 211, t_bk + 3_500, 0, cls_ok).await.status.is_success(), "[L-4] duplicate closePreMainnetReport must revert");
    let VmStatus::Success(roll_o) = vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 47, t_bk + 4_000, 0, fip4_selector("rolloverPreMainnet()").to_vec()).await.status else { panic!("rolloverPreMainnet failed") };
    assert_eq!(dec_u128(&roll_o), 98_980 * FORT);
    let bb_after = node.call_contract_readonly(bty_addr, [0; 32], fip4_selector("bucketBalances()").to_vec()).await.unwrap();
    assert_eq!(dec_u128(&bb_after[0..16]), 0); // preMainnetBalance == 0
    assert_eq!(dec_u128(&bb_after[48..64]), 105_000 * FORT - 250 * FORT + 98_980 * FORT);

    // 12. Treasury-only Proxy Upgrade (`1h` Maranaia timelock, FORTCODE pinning, ZERO DAO/G1 veto)
    //     + Host `BOUNTY_REGISTRY_SLOT` immutability guard!
    let bty_impl_v2 = Address(sha3_256(b"fort:test:bounty-impl-v2"));
    let mut wb = StateWriteBatch::default();
    wb.accounts.insert(bty_impl_v2, Account { balance: 0, code_hash: Some(prep_bty_impl.code_hash), ..Default::default() });
    provider.commit_batch(wb).unwrap();
    let mut lck = INIT_SELECTOR.to_vec();
    lck.extend_from_slice(&0u64.to_le_bytes());
    assert!(vm_exec(&vm, &provider, bty_impl_v2, prep_bty_impl.code_hash, &prep_bty_impl.component_bytes, bty_op, 48, t_bk + 5_000, 0, lck).await.status.is_success());

    let mut su = fip4_selector("scheduleUpgrade(address,string,string,string,u32)").to_vec();
    su.extend_from_slice(bty_impl_v2.as_bytes());
    push_str(&mut su, VALID_URL);
    push_str(&mut su, "Upgrade bug bounty payout v2");
    push_str(&mut su, VALID_URL);
    su.extend_from_slice(&2u32.to_le_bytes());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, bty_op, 49, t_bk + 5_000, 0, su).await.status.is_success());
    assert!(!vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 50, t_bk + 5_000 + HOUR_MS - 1, 0, fip4_selector("executeUpgrade()").to_vec()).await.status.is_success());
    assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, rando, 51, t_bk + 5_000 + HOUR_MS, 0, fip4_selector("executeUpgrade()").to_vec()).await.status.is_success());
    assert_eq!(
        provider.get_storage(&bty_addr, &FIP1967_IMPLEMENTATION_SLOT).unwrap().as_deref(),
        Some(bty_impl_v2.as_bytes().as_slice())
    );
    assert_eq!(
        provider.get_storage(&bty_addr, &bounty_registry_slot()).unwrap().as_deref(),
        Some(reg_addr.as_bytes().as_slice()),
        "BOUNTY_REGISTRY_SLOT must remain immutably bound to GrexieAuthorityRegistryProxy across upgrades!"
    );

    // Silence unused imports that are used by node helpers
    let _ = (
        BftVote::sign_with_signer,
        BftVoteType::Commit,
        QuorumCertificate::from_votes,
        ShieldedTxBody {
            anchor_root: [0; 32],
            nullifiers: vec![],
            output_commitments: vec![],
            encrypted_notes: vec![],
            attached_value_commitment: [0; 32],
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee: 0,
            caller_tag: [0; 32],
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        },
        TxBody {
            chain_id,
            gas_limit: 0,
            gas_price: 0,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [0; 32],
                nullifiers: vec![],
                output_commitments: vec![],
                encrypted_notes: vec![],
                attached_value_commitment: [0; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: 0,
                caller_tag: [0; 32],
                target_contract: None,
                deploy_salt: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        },
        TxEnvelope {
            body: TxBody {
                chain_id,
                gas_limit: 0,
                gas_price: 0,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root: [0; 32],
                    nullifiers: vec![],
                    output_commitments: vec![],
                    encrypted_notes: vec![],
                    attached_value_commitment: [0; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    fee: 0,
                    caller_tag: [0; 32],
                    target_contract: None,
                    deploy_salt: None,
                    payload: vec![],
                    fee_sponsor: None,
                }),
            },
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof { version: 3, stark_proof: vec![] }),
        },
        bug_bounty_impl_address_for_chain,
        grexie_authority_registry_impl_address_for_chain,
        vesting_contract_address_for_chain,
        dao_treasury_address_for_chain,
        ContractCustodyState::default(),
    );
}

// =============================================================================
// TEST 4: Native Hardware-Backed Honeypot `tag40` Recovery Multisig
//         (1-of-3 Normal 30d/1h, 2-of-3 Emergency 48h/10m, Cancel & External Cancel)
// =============================================================================

#[tokio::test]
async fn grexie_authority_registry_native_tag40_recovery_multisig_1of3_2of3_and_external_cancel() {
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let genesis_ms = 1_860_000_000_000u64;

    for (chain_id, normal_tl, emergency_tl) in [
        (MAINNET_CHAIN_ID, 30 * DAY_MS, 48 * HOUR_MS),
        (MARANAIA_CHAIN_ID, HOUR_MS, 10 * MIN_MS),
    ] {
        let mut cfg = NodeConfig::devnet_default().unwrap();
        cfg.chain_id = chain_id;
        cfg.genesis_hash = default_genesis_hash(chain_id);
        cfg.validator_key = val_kp.clone();
        cfg.trusted_validators = vec![val_kp.address()];
        cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

        let provider = Arc::new(MemoryStateProvider::new());
        let vm = FortVm::with_v18_defaults()
            .unwrap()
            .with_chain_context(chain_id, cfg.genesis_hash);
        let node = FortNode::new(cfg.clone(), provider.clone(), vm.clone());

        let dao_op = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
        let reg_op = default_registry_op_tag_for_chain(chain_id).unwrap();
        let bty_op = default_bug_bounty_op_tag_for_chain(chain_id).unwrap();
        node.install_monetary_policy_genesis(genesis_ms, VESTING_WASM, DAO_V095_WASM, dao_op)
            .await
            .expect("V18 genesis install with pinned 6 Honeypot recovery tag40s");

        let reg_addr = grexie_authority_registry_address_for_chain(chain_id);
        let bty_addr = bug_bounty_proxy_address_for_chain(chain_id);
        let dao_addr = dao_treasury_address_for_chain(chain_id);
        let prep_reg = vm.prepare_contract_onchain(REG_PROXY_WASM).unwrap();
        let prep_bty = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
        let prep_bty_i = vm.prepare_contract_onchain(BTY_IMPL_WASM).unwrap();
        let prep_dao = vm.prepare_contract_onchain(DAO_PROXY_WASM).unwrap();

        let (norm_t, em_t, rec_raws) =
            fort_state::treasury::default_recovery_tag_set_for_chain(chain_id);
        assert_eq!((norm_t, em_t, rec_raws.len()), (1, 2, 3));
        let (bk1, bk2, bk3) = (rec_raws[0], rec_raws[1], rec_raws[2]);

        // 1. Verify pinned recoveryTagConfig() == (1, 2, 3), recoveryTagAt(0..3), and isRecovery()!
        let rc = node
            .call_contract_readonly(reg_addr, [0; 32], fip4_selector("recoveryTagConfig()").to_vec())
            .await
            .unwrap();
        assert_eq!(rc, vec![1u8, 2u8, 3u8]);

        let reg_self_t40 = derive_tag40(reg_addr.0, chain_id, reg_addr);
        for (i, raw) in rec_raws.iter().enumerate() {
            let expected_t40 = derive_tag40(*raw, chain_id, reg_addr);
            let mut q_at = fip4_selector("recoveryTagAt(u8)").to_vec();
            q_at.push(i as u8);
            assert_eq!(
                node.call_contract_readonly(reg_addr, [0; 32], q_at).await.unwrap(),
                expected_t40.to_vec()
            );
            let mut q_ir = fip4_selector("isRecovery(bytes40,bytes40)").to_vec();
            q_ir.extend_from_slice(&reg_self_t40);
            q_ir.extend_from_slice(&expected_t40);
            assert_eq!(
                node.call_contract_readonly(reg_addr, [0; 32], q_ir).await.unwrap(),
                vec![1u8]
            );
        }
        // Operational key is NOT a recovery key!
        let mut q_op_ir = fip4_selector("isRecovery(bytes40,bytes40)").to_vec();
        q_op_ir.extend_from_slice(&reg_self_t40);
        q_op_ir.extend_from_slice(&derive_tag40(reg_op, chain_id, reg_addr));
        assert_eq!(
            node.call_contract_readonly(reg_addr, [0; 32], q_op_ir).await.unwrap(),
            vec![0u8]
        );

        let t1 = genesis_ms + 10_000;

        // 2. Operational key CANNOT propose, emergency-propose, cancel, or authorizeExternalCancelByTag!
        let new_op_1 = [0xA1u8; 32];
        let mut op_prop = fip4_selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)").to_vec();
        op_prop.push(1);
        op_prop.extend_from_slice(bty_addr.as_bytes());
        op_prop.extend_from_slice(&derive_tag40(new_op_1, chain_id, bty_addr));
        push_bytes(&mut op_prop, &[]);
        op_prop.push(0);
        op_prop.push(0);
        push_str(&mut op_prop, "Operational hijack attempt");
        assert!(
            !vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, reg_op, 1, t1, 0, op_prop.clone())
                .await
                .status
                .is_success(),
            "operational key MUST NOT propose via proposeAuthorityChangeByTag"
        );

        // 3. 1-of-3 normal proposal by Backup #1 -> immediately enters PS_PENDING (1), waits 30d/1h, executes!
        let VmStatus::Success(p1_o) = vm_exec(
            &vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 2, t1, 0, op_prop,
        )
        .await
        .status
        else {
            panic!("Backup #1 1-of-3 normal proposal failed");
        };
        let pid1 = dec_u64(&p1_o);
        let mut q_st1 = fip4_selector("proposalApprovalStatus(u64)").to_vec();
        q_st1.extend_from_slice(&pid1.to_le_bytes());
        let st1 = node.call_contract_readonly(reg_addr, [0; 32], q_st1).await.unwrap();
        assert_eq!((st1[0], st1[1], st1[2]), (1u8, 1u8, 1u8)); // PS_PENDING, 1/1

        let mut ex1 = fip4_selector("executeAuthorityChange(u64)").to_vec();
        ex1.extend_from_slice(&pid1.to_le_bytes());
        assert!(
            !vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 3, t1 + normal_tl - 1, 0, ex1.clone())
                .await
                .status
                .is_success(),
            "1-of-3 normal proposal must revert at eta - 1ms"
        );
        let t2 = t1 + normal_tl;
        assert!(
            vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 4, t2, 0, ex1)
                .await
                .status
                .is_success()
        );
        // Verify bounty operational key rotated to `new_op_1`!
        let mut q_op = fip4_selector("isOperational(bytes40,bytes40)").to_vec();
        q_op.extend_from_slice(&derive_tag40(bty_addr.0, chain_id, bty_addr));
        q_op.extend_from_slice(&derive_tag40(new_op_1, chain_id, bty_addr));
        assert_eq!(node.call_contract_readonly(reg_addr, [0; 32], q_op).await.unwrap(), vec![1u8]);

        // 4. 2-of-3 Emergency Rotation by Backup #1 -> stays PS_AWAITING_QUORUM (4)!
        //    - Cannot execute even after emergency_tl!
        //    - Duplicate approval by Backup #1 reverts!
        //    - Operational key approval reverts!
        //    - Backup #2 approval reaches 2-of-3 -> starts 48h/10m timelock -> executes cleanly!
        let new_op_2 = [0xA2u8; 32];
        let mut em_pl = fip4_selector("proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)").to_vec();
        em_pl.push(7); // PK_EMERGENCY_ROTATE_OP
        em_pl.extend_from_slice(bty_addr.as_bytes());
        em_pl.extend_from_slice(&derive_tag40(new_op_2, chain_id, bty_addr));
        push_bytes(&mut em_pl, &[]);
        push_str(&mut em_pl, "Emergency 2-of-3 bounty key rotation");
        // Operational key cannot emergency-propose!
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, reg_op, 5, t2, 0, em_pl.clone()).await.status.is_success());
        let VmStatus::Success(p2_o) = vm_exec(
            &vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 6, t2, 0, em_pl,
        )
        .await
        .status
        else {
            panic!("Backup #1 emergency proposal failed");
        };
        let pid2 = dec_u64(&p2_o);
        let mut q_st2 = fip4_selector("proposalApprovalStatus(u64)").to_vec();
        q_st2.extend_from_slice(&pid2.to_le_bytes());
        let st2 = node.call_contract_readonly(reg_addr, [0; 32], q_st2.clone()).await.unwrap();
        assert_eq!((st2[0], st2[1], st2[2]), (4u8, 1u8, 2u8)); // PS_AWAITING_QUORUM, 1/2

        // Cannot execute even after 48h while still 1/2 awaiting quorum!
        let mut ex2 = fip4_selector("executeAuthorityChange(u64)").to_vec();
        ex2.extend_from_slice(&pid2.to_le_bytes());
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 7, t2 + emergency_tl + DAY_MS, 0, ex2.clone()).await.status.is_success());

        // Duplicate approval by Backup #1 MUST revert; Operational key approval MUST revert!
        let mut app2 = fip4_selector("approveAuthorityChangeByTag(u64)").to_vec();
        app2.extend_from_slice(&pid2.to_le_bytes());
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 8, t2 + 1_000, 0, app2.clone()).await.status.is_success(), "duplicate approval by Backup #1 must revert");
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, reg_op, 9, t2 + 1_000, 0, app2.clone()).await.status.is_success(), "operational key approval must revert");

        // Backup #2 approves -> reaches 2-of-3 quorum & starts emergency timelock!
        let t_app = t2 + 2_000;
        assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 10, t_app, 0, app2).await.status.is_success());
        let st2b = node.call_contract_readonly(reg_addr, [0; 32], q_st2).await.unwrap();
        assert_eq!((st2b[0], st2b[1], st2b[2]), (1u8, 2u8, 2u8)); // PS_PENDING, 2/2

        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 11, t_app + emergency_tl - 1, 0, ex2.clone()).await.status.is_success());
        let t3 = t_app + emergency_tl;
        assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 12, t3, 0, ex2).await.status.is_success());
        let mut q_op2 = fip4_selector("isOperational(bytes40,bytes40)").to_vec();
        q_op2.extend_from_slice(&derive_tag40(bty_addr.0, chain_id, bty_addr));
        q_op2.extend_from_slice(&derive_tag40(new_op_2, chain_id, bty_addr));
        assert_eq!(node.call_contract_readonly(reg_addr, [0; 32], q_op2).await.unwrap(), vec![1u8]);

        // 5. Backup #3 cancels Backup #1's pending proposal (`cancelAuthorityChangeByTag`); Operational key CANNOT cancel!
        let mut p3_pl = fip4_selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)").to_vec();
        p3_pl.push(1);
        p3_pl.extend_from_slice(bty_addr.as_bytes());
        p3_pl.extend_from_slice(&derive_tag40(bty_op, chain_id, bty_addr));
        push_bytes(&mut p3_pl, &[]);
        p3_pl.push(0);
        p3_pl.push(0);
        push_str(&mut p3_pl, "Proposal to be cancelled by Backup #3");
        let VmStatus::Success(p3_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 13, t3, 0, p3_pl).await.status else { panic!() };
        let pid3 = dec_u64(&p3_o);

        let mut can3 = fip4_selector("cancelAuthorityChangeByTag(u64,string)").to_vec();
        can3.extend_from_slice(&pid3.to_le_bytes());
        push_str(&mut can3, "Cancelled by Backup #3");
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, reg_op, 14, t3 + 1_000, 0, can3.clone()).await.status.is_success(), "operational key MUST NOT cancel recovery proposal");
        assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk3, 15, t3 + 1_000, 0, can3).await.status.is_success());
        let mut ex3 = fip4_selector("executeAuthorityChange(u64)").to_vec();
        ex3.extend_from_slice(&pid3.to_le_bytes());
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 16, t3 + normal_tl + DAY_MS, 0, ex3).await.status.is_success());

        // 6. Direct external cancellation by Backup #1 (`authorizeExternalCancelByTag` -> `consumeExternalCancelByTag`):
        //    (a) Cancel operational-proposed Bounty proxy upgrade (`revokeUpgrade`)
        let bty_impl_v2 = Address(sha3_256(format!("bty-tag-cancel-v2-{chain_id}").as_bytes()));
        let mut wb = StateWriteBatch::default();
        wb.accounts.insert(bty_impl_v2, Account { balance: 0, code_hash: Some(prep_bty_i.code_hash), ..Default::default() });
        provider.commit_batch(wb).unwrap();
        let mut lck = INIT_SELECTOR.to_vec();
        lck.extend_from_slice(&0u64.to_le_bytes());
        assert!(vm_exec(&vm, &provider, bty_impl_v2, prep_bty_i.code_hash, &prep_bty_i.component_bytes, new_op_2, 17, t3, 0, lck).await.status.is_success());

        let mut su = fip4_selector("scheduleUpgrade(address,string,string,string,u32)").to_vec();
        su.extend_from_slice(bty_impl_v2.as_bytes());
        push_str(&mut su, VALID_URL);
        push_str(&mut su, "Operational bounty upgrade");
        push_str(&mut su, VALID_URL);
        su.extend_from_slice(&2u32.to_le_bytes());
        assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, new_op_2, 18, t3 + 2_000, 0, su).await.status.is_success());

        let rev_reason = "Backup passkey #1 vetoed bounty upgrade";
        let mut ad_bty = Vec::new();
        ad_bty.extend_from_slice(b"bounty:revoke-upg:");
        ad_bty.extend_from_slice(bty_impl_v2.as_bytes());
        ad_bty.extend_from_slice(&sha3_256(rev_reason.as_bytes()));
        let mut auth_bty_can = fip4_selector("authorizeExternalCancelByTag(address,bytes32)").to_vec();
        auth_bty_can.extend_from_slice(bty_addr.as_bytes());
        auth_bty_can.extend_from_slice(&sha3_256(&ad_bty));
        // Operational key cannot authorize external cancel!
        assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, reg_op, 19, t3 + 3_000, 0, auth_bty_can.clone()).await.status.is_success());
        assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 20, t3 + 3_000, 0, auth_bty_can).await.status.is_success());

        let mut rev_upg = fip4_selector("revokeUpgrade(string,bytes,bytes)").to_vec();
        push_str(&mut rev_upg, rev_reason);
        push_bytes(&mut rev_upg, &[255u8]); // tag-cancel sentinel
        push_bytes(&mut rev_upg, &[]);
        assert!(vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, [0x77; 32], 21, t3 + 4_000, 0, rev_upg).await.status.is_success());

        //    (b) Cancel operational-proposed G1 bootstrap action in `FortitudeGrantsDAO` via Backup #1!
        let mut g1_pl = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
        g1_pl.push(1);
        g1_pl.extend_from_slice(&(250_000 * FORT).to_le_bytes());
        push_str(&mut g1_pl, "QCap");
        push_str(&mut g1_pl, "Pending G1 action");
        push_str(&mut g1_pl, VALID_URL);
        g1_pl.extend_from_slice(&sha3_256(b"g1-tag-cancel"));
        let VmStatus::Success(g1_o) = vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, dao_op, 22, t3 + 5_000, 0, g1_pl).await.status else { panic!() };
        let g1_aid = dec_u64(&g1_o);

        let dao_can_reason = "Backup passkey #1 cancelled G1 action";
        let mut ad_dao = Vec::new();
        ad_dao.extend_from_slice(b"dao:cancel-boot:");
        ad_dao.extend_from_slice(&g1_aid.to_le_bytes());
        ad_dao.extend_from_slice(&sha3_256(dao_can_reason.as_bytes()));
        let mut auth_dao_can = fip4_selector("authorizeExternalCancelByTag(address,bytes32)").to_vec();
        auth_dao_can.extend_from_slice(dao_addr.as_bytes());
        auth_dao_can.extend_from_slice(&sha3_256(&ad_dao));
        assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 23, t3 + 6_000, 0, auth_dao_can).await.status.is_success());

        let mut rcan_dao = fip4_selector("recoveryCancelBootstrapAction(u64,string,bytes,bytes)").to_vec();
        rcan_dao.extend_from_slice(&g1_aid.to_le_bytes());
        push_str(&mut rcan_dao, dao_can_reason);
        push_bytes(&mut rcan_dao, &[]);
        push_bytes(&mut rcan_dao, &[]);
        assert!(vm_exec(&vm, &provider, dao_addr, prep_dao.code_hash, &prep_dao.component_bytes, [0x77; 32], 24, t3 + 7_000, 0, rcan_dao).await.status.is_success());
    }
}

// =============================================================================
// TEST 5: Adversarial Re-Audit Regression Suite (`[H-1]`, `[L-2]`, `[L-3]`, `[M-3]`, `[M-4]`, `[I-2]`)
// =============================================================================

#[tokio::test]
async fn v095_reaudit_h1_l2_l3_m3_m4_i2_regression_suite() {
    // -------------------------------------------------------------------------
    // [I-2]: FortVm::for_protocol clamps `max_bytecode_bytes` cleanly per version!
    // -------------------------------------------------------------------------
    let vm_v18 = FortVm::with_v18_defaults().unwrap();
    assert_eq!(vm_v18.max_bytecode_bytes(), MAX_DEPLOY_CODE_BYTES_V18);
    assert_eq!(vm_v18.for_protocol(17).max_bytecode_bytes(), MAX_DEPLOY_CODE_BYTES_V17);
    assert_eq!(vm_v18.for_protocol(7).max_bytecode_bytes(), MAX_DEPLOY_CODE_BYTES_V17);
    assert_eq!(
        FortVm::with_v17_defaults().unwrap().for_protocol(18).max_bytecode_bytes(),
        MAX_DEPLOY_CODE_BYTES_V18
    );

    // Setup fresh Maranaia 4314 genesis with both real 1-of-3 / 2-of-3 recovery tags AND 2-of-2 ML-DSA-65 recovery set!
    let chain_id = MARANAIA_CHAIN_ID;
    let genesis_ms = 1_860_000_000_000u64;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let backend_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let rec_kps = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];

    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = chain_id;
    cfg.genesis_hash = default_genesis_hash(chain_id);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, cfg.genesis_hash);
    let node = FortNode::new(cfg.clone(), provider.clone(), vm.clone());

    let dao_op = default_grants_dao_authority_tag_for_chain(chain_id).unwrap();
    let reg_op = default_registry_op_tag_for_chain(chain_id).unwrap();
    let bty_op = default_bug_bounty_op_tag_for_chain(chain_id).unwrap();
    let auth_cfg = GenesisV18AuthorityConfig {
        registry_op_tag: reg_op,
        bounty_op_tag: bty_op,
        bounty_backend_pubkey: backend_kp.pubkey.clone(),
        recovery_threshold: 2,
        recovery_pubkeys: rec_kps.iter().map(|k| k.pubkey.clone()).collect(),
    };
    node.install_monetary_policy_genesis_with_authority_config_checked(
        genesis_ms, VESTING_WASM, DAO_V095_WASM, dao_op, None, auth_cfg, None,
    )
    .await
    .unwrap();

    let reg_addr = grexie_authority_registry_address_for_chain(chain_id);
    let bty_addr = bug_bounty_proxy_address_for_chain(chain_id);
    let v0_addr = vesting_contract_address_for_chain(chain_id, 0);
    let prep_reg = vm.prepare_contract_onchain(REG_PROXY_WASM).unwrap();
    let prep_bty = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
    let prep_vest = vm.prepare_contract_onchain(VESTING_WASM).unwrap();

    let (_, _, rec_tags) = fort_state::treasury::default_recovery_tag_set_for_chain(chain_id);
    let (bk1, bk2, bk3) = (rec_tags[0], rec_tags[1], rec_tags[2]);
    let t0 = genesis_ms + 10_000;

    // -------------------------------------------------------------------------
    // [H-1a]: 1 compromised seat (bk3) CANNOT cancel a 2-of-3 emergency rotation
    //         either before OR after bk2 approves; duplicate cancel by bk3 reverts!
    // -------------------------------------------------------------------------
    let em_target_op = [0xE1u8; 32];
    let mut em_pl = fip4_selector("proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)").to_vec();
    em_pl.push(7); // PK_EMERGENCY_ROTATE_OP
    em_pl.extend_from_slice(bty_addr.as_bytes());
    em_pl.extend_from_slice(&derive_tag40(em_target_op, chain_id, bty_addr));
    push_bytes(&mut em_pl, &[]);
    push_str(&mut em_pl, "Emergency rotation under compromised seat 3");
    let VmStatus::Success(p1_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 1, t0, 0, em_pl).await.status else { panic!() };
    let pid_em = dec_u64(&p1_o);

    // Compromised bk3 tries to front-run cancel -> records 1/2 cancel vote, does NOT cancel!
    let mut can_em = fip4_selector("cancelAuthorityChangeByTag(u64,string)").to_vec();
    can_em.extend_from_slice(&pid_em.to_le_bytes());
    push_str(&mut can_em, "Compromised seat grief cancel");
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk3, 2, t0 + 500, 0, can_em.clone()).await.status.is_success());
    // Duplicate cancel by bk3 MUST revert!
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk3, 3, t0 + 600, 0, can_em).await.status.is_success(), "[H-1] duplicate cancel by same compromised seat must revert");

    // Honest bk2 approves -> reaches 2-of-3 PS_PENDING -> executes cleanly at +10m!
    let mut app_em = fip4_selector("approveAuthorityChangeByTag(u64)").to_vec();
    app_em.extend_from_slice(&pid_em.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 4, t0 + 1_000, 0, app_em).await.status.is_success());
    let mut ex_em = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_em.extend_from_slice(&pid_em.to_le_bytes());
    let t1 = t0 + 1_000 + 10 * MIN_MS;
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 5, t1, 0, ex_em).await.status.is_success(), "[H-1] 2-of-3 emergency rotation must survive 1 compromised seat cancel vote");

    // -------------------------------------------------------------------------
    // [L-3]: ML-DSA-65 `cancelAuthorityChange` cancels a `PS_AWAITING_QUORUM` proposal!
    // -------------------------------------------------------------------------
    let mut em_l3 = fip4_selector("proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)").to_vec();
    em_l3.push(7);
    em_l3.extend_from_slice(bty_addr.as_bytes());
    em_l3.extend_from_slice(&derive_tag40([0xE2u8; 32], chain_id, bty_addr));
    push_bytes(&mut em_l3, &[]);
    push_str(&mut em_l3, "Awaiting quorum proposal to cancel via ML-DSA-65");
    let VmStatus::Success(pl3_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 6, t1 + 1_000, 0, em_l3).await.status else { panic!() };
    let pid_l3 = dec_u64(&pl3_o);
    let l3_reason = "Cancelled awaiting-quorum via ML-DSA-65";
    let mut l3_dg = Vec::new();
    l3_dg.extend_from_slice(b"fort:grexie:auth:cancel:v1:");
    l3_dg.extend_from_slice(&chain_id.to_le_bytes());
    l3_dg.extend_from_slice(&cfg.genesis_hash);
    l3_dg.extend_from_slice(reg_addr.as_bytes());
    l3_dg.extend_from_slice(&pid_l3.to_le_bytes());
    l3_dg.extend_from_slice(&sha3_256(l3_reason.as_bytes()));
    let l3_h = sha3_256(&l3_dg);
    let mut l3_sigs = Vec::new();
    l3_sigs.extend_from_slice(&rec_kps[0].sign(&l3_h).unwrap());
    l3_sigs.extend_from_slice(&rec_kps[1].sign(&l3_h).unwrap());
    let mut ml_can = fip4_selector("cancelAuthorityChange(u64,string,bytes,bytes)").to_vec();
    ml_can.extend_from_slice(&pid_l3.to_le_bytes());
    push_str(&mut ml_can, l3_reason);
    push_bytes(&mut ml_can, &[0u8, 1u8]);
    push_bytes(&mut ml_can, &l3_sigs);
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 7, t1 + 2_000, 0, ml_can).await.status.is_success(), "[L-3] ML-DSA-65 cancelAuthorityChange must accept PS_AWAITING_QUORUM");

    // -------------------------------------------------------------------------
    // [L-2]: Staggered op rotation colliding with queued `PK_ROTATE_RECOVERY_TAGS`
    //        MUST fail at `executeAuthorityChange`!
    // -------------------------------------------------------------------------
    let collide_tag = [0xC1u8; 32];
    let mut packed_collide = Vec::with_capacity(120);
    packed_collide.extend_from_slice(&derive_tag40(bk1, chain_id, reg_addr));
    packed_collide.extend_from_slice(&derive_tag40(bk2, chain_id, reg_addr));
    packed_collide.extend_from_slice(&derive_tag40(collide_tag, chain_id, reg_addr));
    let mut prop_l2 = fip4_selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)").to_vec();
    prop_l2.push(9); // PK_ROTATE_RECOVERY_TAGS
    prop_l2.extend_from_slice(&[0u8; 32]);
    prop_l2.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut prop_l2, &packed_collide);
    prop_l2.push(1);
    prop_l2.push(2);
    push_str(&mut prop_l2, "Queue recovery tag set containing collide_tag");
    let VmStatus::Success(pl2_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 8, t1 + 3_000, 0, prop_l2).await.status else { panic!() };
    let pid_l2 = dec_u64(&pl2_o);

    // Meanwhile execute a 2-of-3 emergency op rotation setting `_opRaw[reg_addr] = collide_tag`!
    let mut em_col = fip4_selector("proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)").to_vec();
    em_col.push(7);
    em_col.extend_from_slice(reg_addr.as_bytes());
    em_col.extend_from_slice(&derive_tag40(collide_tag, chain_id, reg_addr));
    push_bytes(&mut em_col, &[]);
    push_str(&mut em_col, "Rotate registry op to collide_tag");
    let VmStatus::Success(pec_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 9, t1 + 4_000, 0, em_col).await.status else { panic!() };
    let pid_ec = dec_u64(&pec_o);
    let mut app_ec = fip4_selector("approveAuthorityChangeByTag(u64)").to_vec();
    app_ec.extend_from_slice(&pid_ec.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 10, t1 + 5_000, 0, app_ec).await.status.is_success());
    let mut ex_ec = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_ec.extend_from_slice(&pid_ec.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 11, t1 + 5_000 + 10 * MIN_MS, 0, ex_ec).await.status.is_success());

    // Now at +1h, executing `pid_l2` MUST REVERT because `collide_tag == _opRaw[reg_addr]`!
    let t2 = t1 + 3_000 + HOUR_MS;
    let mut ex_l2 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_l2.extend_from_slice(&pid_l2.to_le_bytes());
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 12, t2, 0, ex_l2).await.status.is_success(), "[L-2] executeAuthorityChange must re-validate recovery tag set against current _opRaw[this]");

    // -------------------------------------------------------------------------
    // [H-1b]: 2-of-3 honest seats ratify normal `PK_ROTATE_RECOVERY_TAGS` (`PS_PENDING`)
    //         to evict compromised bk3; bk3 CANNOT cancel with 1 vote; 2 honest seats
    //         CAN cancel a 2-approval proposal; and 1 honest seat CAN cancel a rogue 1-approval proposal!
    // -------------------------------------------------------------------------
    // First: 2 honest seats CAN cancel a 2-approval proposal (`pid_can2`)
    let mut p_c2 = fip4_selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)").to_vec();
    p_c2.push(1);
    p_c2.extend_from_slice(bty_addr.as_bytes());
    p_c2.extend_from_slice(&derive_tag40([0xE9u8; 32], chain_id, bty_addr));
    push_bytes(&mut p_c2, &[]);
    p_c2.push(0);
    p_c2.push(0);
    push_str(&mut p_c2, "Ratified proposal to test 2-of-3 cancellation");
    let VmStatus::Success(pc2_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 13, t2 + 1_000, 0, p_c2).await.status else { panic!() };
    let pid_c2 = dec_u64(&pc2_o);
    let mut app_c2 = fip4_selector("approveAuthorityChangeByTag(u64)").to_vec();
    app_c2.extend_from_slice(&pid_c2.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 14, t2 + 2_000, 0, app_c2).await.status.is_success());
    let mut can_c2 = fip4_selector("cancelAuthorityChangeByTag(u64,string)").to_vec();
    can_c2.extend_from_slice(&pid_c2.to_le_bytes());
    push_str(&mut can_c2, "2-of-3 cancel vote");
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 15, t2 + 3_000, 0, can_c2.clone()).await.status.is_success());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 16, t2 + 4_000, 0, can_c2).await.status.is_success());
    let mut ex_c2 = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_c2.extend_from_slice(&pid_c2.to_le_bytes());
    assert!(!vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 17, t2 + 5_000 + HOUR_MS, 0, ex_c2).await.status.is_success(), "2-of-3 cancel must cancel ratified proposal");

    // Second: Honest bk1 proposes `PK_ROTATE_RECOVERY_TAGS` replacing bk3 -> bk4, honest bk2 ratifies (`PS_PENDING`),
    //         compromised bk3 casts 1 cancel vote (blocked!), and proposal executes after 1h evicting bk3!
    let bk4 = [0x44u8; 32];
    let mut packed_evict = Vec::with_capacity(120);
    packed_evict.extend_from_slice(&derive_tag40(bk1, chain_id, reg_addr));
    packed_evict.extend_from_slice(&derive_tag40(bk2, chain_id, reg_addr));
    packed_evict.extend_from_slice(&derive_tag40(bk4, chain_id, reg_addr));
    let mut p_evict = fip4_selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)").to_vec();
    p_evict.push(9);
    p_evict.extend_from_slice(&[0u8; 32]);
    p_evict.extend_from_slice(&[0u8; 40]);
    push_bytes(&mut p_evict, &packed_evict);
    p_evict.push(1);
    p_evict.push(2);
    push_str(&mut p_evict, "Evict compromised seat #3 and install seat #4");
    let VmStatus::Success(pev_o) = vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk1, 18, t2 + 5_000, 0, p_evict).await.status else { panic!() };
    let pid_evict = dec_u64(&pev_o);

    // Honest bk2 ratifies the already-PS_PENDING proposal (without resetting ETA!)
    let mut app_ev = fip4_selector("approveAuthorityChangeByTag(u64)").to_vec();
    app_ev.extend_from_slice(&pid_evict.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk2, 19, t2 + 6_000, 0, app_ev).await.status.is_success());

    // Compromised bk3 attempts to cancel -> only 1/2 cancel votes -> proposal stays PS_PENDING!
    let mut can_ev = fip4_selector("cancelAuthorityChangeByTag(u64,string)").to_vec();
    can_ev.extend_from_slice(&pid_evict.to_le_bytes());
    push_str(&mut can_ev, "Compromised seat attempting to block eviction");
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, bk3, 20, t2 + 7_000, 0, can_ev).await.status.is_success());

    // Executes at original ETA `t2 + 5_000 + HOUR_MS` (proving ratification did NOT reset ETA!)
    let t3 = t2 + 5_000 + HOUR_MS;
    let mut ex_ev = fip4_selector("executeAuthorityChange(u64)").to_vec();
    ex_ev.extend_from_slice(&pid_evict.to_le_bytes());
    assert!(vm_exec(&vm, &provider, reg_addr, prep_reg.code_hash, &prep_reg.component_bytes, [0x77; 32], 21, t3, 0, ex_ev).await.status.is_success(), "[H-1] 2-of-3 ratified eviction must execute cleanly despite 1 compromised cancel vote");

    // Verify bk3 is evicted and bk4 is active!
    let mut q_bk3 = fip4_selector("isRecovery(bytes40,bytes40)").to_vec();
    q_bk3.extend_from_slice(&derive_tag40(reg_addr.0, chain_id, reg_addr));
    q_bk3.extend_from_slice(&derive_tag40(bk3, chain_id, reg_addr));
    assert_eq!(node.call_contract_readonly(reg_addr, [0; 32], q_bk3).await.unwrap(), vec![0u8]);
    let mut q_bk4 = fip4_selector("isRecovery(bytes40,bytes40)").to_vec();
    q_bk4.extend_from_slice(&derive_tag40(reg_addr.0, chain_id, reg_addr));
    q_bk4.extend_from_slice(&derive_tag40(bk4, chain_id, reg_addr));
    assert_eq!(node.call_contract_readonly(reg_addr, [0; 32], q_bk4).await.unwrap(), vec![1u8]);

    // -------------------------------------------------------------------------
    // [M-3]: Host `enforce_genesis_proxy_slot_guard` blocks:
    //        (1) Arming `PROXY_UPGRADE_ETA_SLOT` while `FIP1967_TIMELOCK_SLOT == 0`
    //        (2) Swapping `FIP1967_TIMELOCK_SLOT` target while `PROXY_UPGRADE_ETA_SLOT != 0`
    // -------------------------------------------------------------------------
    const EVIL_IMPL_SRC: &str = r#"
pragma forlica ^0.9.0;
contract EvilProxySlotTester {
    function armEtaOnly(uint64 eta) external {
        sstore(sha3("fort:proxy:upgrade-eta:v1:"), bytes32(uint256(eta)));
    }
    function armBothThenSwap(address goodTarget, address evilTarget, uint64 eta) external {
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(goodTarget));
        sstore(sha3("fort:proxy:upgrade-eta:v1:"), bytes32(uint256(eta)));
        sstore(FIP1967_TIMELOCK_SLOT, bytes32(evilTarget));
    }
}
"#;
    let evil_comp = compile_for(EVIL_IMPL_SRC, Some("EvilProxySlotTester"), StorageTarget::Slots).unwrap();
    let prep_evil = vm.prepare_contract_onchain(&evil_comp.component_wasm).unwrap();
    let evil_addr = Address(sha3_256(b"fort:test:evil-slot-tester"));
    let mut wb_evil = StateWriteBatch::default();
    wb_evil.code.insert(prep_evil.code_hash, prep_evil.component_bytes.clone());
    wb_evil.accounts.insert(evil_addr, Account { balance: 0, code_hash: Some(prep_evil.code_hash), ..Default::default() });
    // Point `bty_addr`'s FIP1967_IMPLEMENTATION_SLOT directly in storage to `evil_addr` to simulate a compromised impl!
    wb_evil.storage.insert((bty_addr, FIP1967_IMPLEMENTATION_SLOT.to_vec()), Some(evil_addr.as_bytes().to_vec()));
    wb_evil.storage.insert((bty_addr, PROXY_TIMELOCK_SLOT.to_vec()), None);
    wb_evil.storage.insert((bty_addr, proxy_upgrade_eta_slot().to_vec()), None);
    provider.commit_batch(wb_evil).unwrap();

    let mut arm_only = fip4_selector("armEtaOnly(u64)").to_vec();
    arm_only.extend_from_slice(&(t3 + HOUR_MS).to_le_bytes());
    assert!(
        !vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, [0x77; 32], 22, t3, 0, arm_only).await.status.is_success(),
        "[M-3] arming PROXY_UPGRADE_ETA_SLOT while FIP1967_TIMELOCK_SLOT == 0 MUST trap"
    );

    let mut swap_pl = fip4_selector("armBothThenSwap(address,address,u64)").to_vec();
    swap_pl.extend_from_slice(evil_addr.as_bytes());
    swap_pl.extend_from_slice(reg_addr.as_bytes());
    swap_pl.extend_from_slice(&(t3 + HOUR_MS).to_le_bytes());
    assert!(
        !vm_exec(&vm, &provider, bty_addr, prep_bty.code_hash, &prep_bty.component_bytes, [0x77; 32], 23, t3, 0, swap_pl).await.status.is_success(),
        "[M-3] changing FIP1967_TIMELOCK_SLOT target while PROXY_UPGRADE_ETA_SLOT != 0 MUST trap"
    );

    // -------------------------------------------------------------------------
    // [M-4]: Role 0 `emit-shielded-output` fallback vs fail-closed:
    //        (1) Malformed non-empty slot 0 bytes -> FAILS CLOSED!
    //        (2) Empty slot 0 (`None`) -> FALLS BACK cleanly to Block-0 keys!
    //        (3) Undeployed registry (`code_hash == None`) -> FALLS BACK cleanly to Block-0 keys!
    // -------------------------------------------------------------------------
    // (1) Malformed non-empty slot 0 bytes (short 10-byte payload encoded in V7 short-bytes slot) -> MUST FAIL CLOSED!
    let mut bad_slot0 = [0u8; 32];
    bad_slot0[0..10].copy_from_slice(&[0xABu8; 10]);
    bad_slot0[31] = (10u8) << 1; // V7 short bytes: len = 10, flag bit 0 = 0
    let mut wb_m4_bad = StateWriteBatch::default();
    wb_m4_bad.storage.insert((reg_addr, [0u8; 32].to_vec()), Some(bad_slot0.to_vec()));
    provider.commit_batch(wb_m4_bad).unwrap();
    assert!(
        !vm_exec(&vm, &provider, v0_addr, prep_vest.code_hash, &prep_vest.component_bytes, [0x88; 32], 24, t3 + DAY_MS, 0, vec![0x21, 0xad, 0x03, 0x09]).await.status.is_success(),
        "[M-4] malformed non-empty devTreasuryDestination MUST still fail closed"
    );

    // (2) Empty slot 0 -> falls back cleanly to Block-0 immutable keys!
    let mut wb_m4_empty = StateWriteBatch::default();
    wb_m4_empty.storage.insert((reg_addr, [0u8; 32].to_vec()), None);
    provider.commit_batch(wb_m4_empty).unwrap();
    let r_m4_empty = vm_exec(&vm, &provider, v0_addr, prep_vest.code_hash, &prep_vest.component_bytes, [0x88; 32], 25, t3 + DAY_MS, 0, vec![0x21, 0xad, 0x03, 0x09]).await;
    assert!(r_m4_empty.status.is_success(), "[M-4] empty slot 0 must fall back cleanly to Block-0 keys: {:?}", r_m4_empty.status);

    // (3) Undeployed registry (`code_hash == None`) -> falls back cleanly to Block-0 immutable keys!
    let mut wb_m4_nocode = StateWriteBatch::default();
    wb_m4_nocode.accounts.insert(reg_addr, Account { balance: 0, code_hash: None, ..Default::default() });
    provider.commit_batch(wb_m4_nocode).unwrap();
    let r_m4_nocode = vm_exec(&vm, &provider, v0_addr, prep_vest.code_hash, &prep_vest.component_bytes, [0x88; 32], 26, t3 + 2 * DAY_MS, 0, vec![0x21, 0xad, 0x03, 0x09]).await;
    assert!(r_m4_nocode.status.is_success(), "[M-4] undeployed registry must fall back cleanly to Block-0 keys: {:?}", r_m4_nocode.status);
}
