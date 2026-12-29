//! End-to-End FortVm Verification Suite for `FIP-116` `FortitudeGrantsDAO.for`:
//! - Compilation size strictly <= 65,536 bytes (`64 KiB` Maranaia/Mainnet deploy cap)
//! - Grexie Initial Grant Authority bootstrap + irreversible transition to permissionless DAO
//! - Open participant registration with on-chain KoalaBear `forts2:` checksum validation & display-addr lookup
//! - Sound 3D reputation gating (`R_val`, `R_grant`, `R_rev`), dissenting-vote protection, non-amplification
//! - Grant applications with explicit per-grant vesting terms (upfront %, cliff, linear vesting, milestones)
//! - Reputation-weighted voting, timelock, `> 1/3` emergency veto brake, quarterly expenditure limits
//! - Real `FIP-115` custody funding (`custody.accept`) & real `shielded.emitNote` payouts decrypted by
//!   the recipient's Honeypot-compatible `ShieldedWallet` (`NoteScanner` / `EncryptedNote::decrypt`)
//! - Pool 4 (`5%`) DAO-Approved Smart Contract Sponsorship Registry, non-extractability & expiry clawback

use forc::{compile_for, StorageTarget};
use fort_crypto::{
    fip4_selector, sha3_256, Address, PqKeypair, ShieldedWallet, SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use std::sync::Arc;

const DAO_SRC: &str = include_str!("../../../contracts/FortitudeGrantsDAO.for");
const FORT: u128 = 1_000_000_000_000_000_000;
const DAY_MS: u64 = 86_400_000;

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn decode_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

fn decode_u128(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn forts2_checksum(spend_pk: &[u8; 32], viewing_ek: &[u8]) -> [u8; 4] {
    let mut pre = Vec::with_capacity(15 + 32 + viewing_ek.len());
    pre.extend_from_slice(b"fort:forts2:v1:");
    pre.extend_from_slice(spend_pk);
    pre.extend_from_slice(viewing_ek);
    let h = sha3_256(&pre);
    [h[0], h[1], h[2], h[3]]
}

#[allow(clippy::too_many_arguments)]
async fn vm_call_with_value(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    contract: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    caller_tag: [u8; 32],
    height: u64,
    timestamp_ms: u64,
    attached_value: u128,
    payload: Vec<u8>,
) -> fort_vm::VmExecutionResult {
    let mut tx_seed = Vec::with_capacity(48);
    tx_seed.extend_from_slice(&height.to_le_bytes());
    tx_seed.extend_from_slice(&timestamp_ms.to_le_bytes());
    tx_seed.extend_from_slice(&caller_tag);
    let ctx = ChainCallContext {
        block_height: height,
        block_timestamp: timestamp_ms,
        tx_hash: sha3_256(&tx_seed),
        caller_tag,
        contract_address: contract,
        attached_value_commitment: [0u8; 32],
        disclosed_value: if attached_value > 0 {
            Some(attached_value)
        } else {
            None
        },
        has_mode_b_deposit: false,
    };
    let acct_bal = provider
        .get_account(&contract)
        .unwrap()
        .map(|a| a.balance)
        .unwrap_or(0);
    let res = vm
        .execute_contract(
            code_hash,
            comp,
            ctx,
            payload,
            10_000_000,
            StateSnapshot::from_provider(provider.clone()),
            AccessScope::Unrestricted,
            acct_bal.saturating_add(attached_value),
        )
        .await
        .expect("vm execute");
    if let VmStatus::Success(_) = &res.status {
        if let Some(mut batch) = res.write_batch.clone() {
            let mut acct = provider
                .get_account(&contract)
                .unwrap()
                .unwrap_or_default();
            acct.balance = acct
                .balance
                .saturating_add(res.custody_accepted_amount)
                .saturating_add(res.sponsor_custody_reclaimed)
                .saturating_sub(res.emitted_value_total)
                .saturating_sub(res.sponsor_custody_funded);
            batch.accounts.insert(contract, acct);
            provider.commit_batch(batch).unwrap();
        }
    }
    res
}

#[tokio::test]
async fn fip116_grants_dao_full_lifecycle_vesting_honeypot_payouts_and_sponsorship_registry() {
    // 1. Compile FortitudeGrantsDAO.for & verify <= 65,536-byte deploy ceiling
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    assert!(
        compiled.component_wasm.len() <= 65_536,
        "FortitudeGrantsDAO exceeds 64 KiB cap: {} bytes",
        compiled.component_wasm.len()
    );

    let vm = FortVm::with_v13_defaults().unwrap();
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch
        .code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(
        dao_addr,
        Account {
            balance: 0,
            code_hash: Some(prepared.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    let dave_unranked = [0x44u8; 32];
    let t0: u64 = 1_900_000_000_000;

    // 2. Initialize DAO on Maranaia Chain 4314 with Grexie as Initial Grant Authority
    let mut init_pl = vec![0u8, 0, 0, 0]; // reserved 0x00000000 init selector
    init_pl.extend_from_slice(&4314u64.to_le_bytes()); // chainId
    init_pl.extend_from_slice(&(7 * DAY_MS).to_le_bytes()); // votingPeriodMs = 7d
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes()); // timelockMs = 3d
    init_pl.extend_from_slice(&1500u16.to_le_bytes()); // quorumBps = 15%
    init_pl.extend_from_slice(&5500u16.to_le_bytes()); // approvalBps = >55%
    let r = vm_call_with_value(
        &vm,
        &provider,
        dao_addr,
        prepared.code_hash,
        &prepared.component_bytes,
        grexie,
        1,
        t0,
        0,
        init_pl,
    )
    .await;
    assert!(r.status.is_success(), "init failed: {:?}", r.status);

    // 3. Fund ring-fenced Pools 1 (Ecosystem: 50,000 FORT) & 4 (Sponsored Tx: 25,000 FORT) via FIP-115 custody
    for (pool_id, amt) in [(1u8, 50_000 * FORT), (4u8, 25_000 * FORT)] {
        let mut pl = fip4_selector("fundPool(u8)").to_vec();
        pl.push(pool_id);
        let r = vm_call_with_value(
            &vm,
            &provider,
            dao_addr,
            prepared.code_hash,
            &prepared.component_bytes,
            grexie,
            2 + u64::from(pool_id),
            t0 + 1_000,
            amt,
            pl,
        )
        .await;
        assert!(r.status.is_success(), "fundPool({pool_id}) failed: {:?}", r.status);
        assert_eq!(r.custody_accepted_amount, amt);
    }

    // 4. Open registration with REAL Honeypot-compatible KoalaBear forts2: wallet for Alice
    //    `registerParticipant` requires `d == bytes32(0)`; display address is bound separately
    //    via ML-DSA-65 proof-of-possession `linkDisplayAddress(d, pk, sig)`!
    let alice_wallet = ShieldedWallet::generate().expect("generate alice Honeypot wallet");
    let alice_pay = alice_wallet.payment_address();
    let alice_csum = forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek);
    let alice_kp = PqKeypair::generate(SigAlg::MlDsa65).expect("ML-DSA-65 keypair");
    let mut addr_pre = Vec::with_capacity(13 + alice_kp.pubkey.len());
    addr_pre.extend_from_slice(b"fort:addr:v1:");
    addr_pre.extend_from_slice(&alice_kp.pubkey);
    let alice_display_bytes = sha3_256(&addr_pre);

    // Non-zero display address in registerParticipant MUST revert
    let mut bad_disp = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut bad_disp, "alice.dev");
    push_str(&mut bad_disp, "https://github.com/alice");
    bad_disp.extend_from_slice(&alice_display_bytes);
    bad_disp.extend_from_slice(&alice_pay.spend_pk);
    push_bytes(&mut bad_disp, &alice_pay.viewing_ek);
    bad_disp.extend_from_slice(&alice_csum);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 9, t0 + 1_500, 0, bad_disp,
    ).await;
    assert!(!r.status.is_success(), "unproven non-zero display address in registerParticipant must revert");

    // Bad checksum MUST revert
    let mut bad_reg = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut bad_reg, "alice.dev");
    push_str(&mut bad_reg, "https://github.com/alice");
    bad_reg.extend_from_slice(&[0u8; 32]);
    bad_reg.extend_from_slice(&alice_pay.spend_pk);
    push_bytes(&mut bad_reg, &alice_pay.viewing_ek);
    bad_reg.extend_from_slice(&[alice_csum[0] ^ 0xFF, alice_csum[1], alice_csum[2], alice_csum[3]]);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 10, t0 + 2_000, 0, bad_reg,
    ).await;
    assert!(!r.status.is_success(), "bad forts2 checksum must revert");

    // Valid registration with d == 0 succeeds, followed by ML-DSA-65 PoP linkDisplayAddress!
    let mut reg_pl = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut reg_pl, "alice.dev");
    push_str(&mut reg_pl, "https://github.com/alice");
    reg_pl.extend_from_slice(&[0u8; 32]);
    reg_pl.extend_from_slice(&alice_pay.spend_pk);
    push_bytes(&mut reg_pl, &alice_pay.viewing_ek);
    reg_pl.extend_from_slice(&alice_csum);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_000, 0, reg_pl,
    ).await;
    assert!(r.status.is_success(), "alice registration failed: {:?}", r.status);

    let mut pop_pre = Vec::new();
    pop_pre.extend_from_slice(b"fort:grants:pop:v1:");
    pop_pre.extend_from_slice(&4314u64.to_le_bytes());
    pop_pre.extend_from_slice(dao_addr.as_bytes());
    pop_pre.extend_from_slice(&alice);
    pop_pre.extend_from_slice(&alice_display_bytes);
    let pop_dg = sha3_256(&pop_pre);
    let pop_sig = alice_kp.sign(&pop_dg).expect("ML-DSA-65 sign PoP");
    let mut link_pl = fip4_selector("linkDisplayAddress(bytes32,bytes,bytes)").to_vec();
    link_pl.extend_from_slice(&alice_display_bytes);
    push_bytes(&mut link_pl, &alice_kp.pubkey);
    push_bytes(&mut link_pl, &pop_sig);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_100, 0, link_pl,
    ).await;
    assert!(r.status.is_success(), "alice linkDisplayAddress failed: {:?}", r.status);

    let mut lookup_pl = fip4_selector("tagByDisplayAddr(bytes32)").to_vec();
    lookup_pl.extend_from_slice(&alice_display_bytes);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 12, t0 + 2_200, 0, lookup_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("lookup failed") };
    assert_eq!(out.as_slice(), &alice, "display_addr must map back to Alice's caller_tag");

    // 5. Grexie (Initial Grant Authority) grants reputation to Bob (3 units @ 100%) and Carol (2 units @ 80% + reviewer 80%)
    for (who, v_bps, units, rev_bps, h) in [
        (bob, 10_000u16, 3u64, 0u16, 13u64),
        (carol, 8_000u16, 2u64, 8_000u16, 14u64),
    ] {
        let mut pl = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&who);
        pl.extend_from_slice(&v_bps.to_le_bytes());
        pl.extend_from_slice(&units.to_le_bytes());
        pl.extend_from_slice(&rev_bps.to_le_bytes());
        let r = vm_call_with_value(
            &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, h, t0 + 3_000, 0, pl,
        ).await;
        assert!(r.status.is_success(), "setReputation failed: {:?}", r.status);
    }

    // 6. Alice proposes Grant #1 with explicit vesting terms:
    //    10,000 FORT from Pool 1, 20% upfront (2,000), 30-day cliff, 120-day linear vesting, 2 milestones!
    let mut sub_pl = fip4_selector(
        "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
    )
    .to_vec();
    sub_pl.push(1u8); // Pool 1 Ecosystem
    push_str(&mut sub_pl, "Forlica ZK SDK & Wallet Bridge");
    push_str(&mut sub_pl, "https://grants.fortitude.grexie.com/specs/1");
    sub_pl.extend_from_slice(&sha3_256(b"spec-v1"));
    sub_pl.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    sub_pl.extend_from_slice(&2000u16.to_le_bytes()); // 20% upfront
    sub_pl.extend_from_slice(&(30 * DAY_MS).to_le_bytes()); // 30d cliff
    sub_pl.extend_from_slice(&(120 * DAY_MS).to_le_bytes()); // 120d linear vest (fits within 180d bootstrapSunsetMs)
    sub_pl.push(2u8); // 2 milestones
    sub_pl.extend_from_slice(&[0u8; 32]); // no sponsored contract
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 15, t0 + 4_000, 0, sub_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("submitProposal failed: {:?}", r.status) };
    let pid1 = decode_u64(&out);
    assert_eq!(pid1, 1);

    // 7. Voting: zero-reputation Dave MUST be rejected; Bob (YES) & Carol (NO) succeed; dissenting Carol keeps full rep!
    let mut vote_dave = fip4_selector("castVote(u64,u8)").to_vec();
    vote_dave.extend_from_slice(&pid1.to_le_bytes());
    vote_dave.push(1u8);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 16, t0 + 5_000, 0, vote_dave,
    ).await;
    assert!(!r.status.is_success(), "zero-reputation user must not vote");

    for (voter, choice, h) in [(bob, 1u8, 17u64), (carol, 2u8, 18u64)] {
        let mut pl = fip4_selector("castVote(u64,u8)").to_vec();
        pl.extend_from_slice(&pid1.to_le_bytes());
        pl.push(choice);
        let r = vm_call_with_value(
            &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voter, h, t0 + 6_000, 0, pl,
        ).await;
        assert!(r.status.is_success(), "castVote failed: {:?}", r.status);
    }

    // Verify Carol's dissenting NO vote caused ZERO reputation loss
    let mut ep_pl = fip4_selector("effectiveVotingPower(tag32)").to_vec();
    ep_pl.extend_from_slice(&carol);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 19, t0 + 7_000, 0, ep_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("effectiveVotingPower failed") };
    assert_eq!(decode_u128(&out), 16_000, "dissenting NO vote must preserve 100% voting power");

    // 8. Queue after 7d voting period, wait 3d timelock, finalize & award!
    let t_after_vote = t0 + 7 * DAY_MS + 10_000;
    let mut q_pl = fip4_selector("queueProposal(u64)").to_vec();
    q_pl.extend_from_slice(&pid1.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 20, t_after_vote, 0, q_pl,
    ).await;
    assert!(r.status.is_success(), "queueProposal failed: {:?}", r.status);

    // Finalizing BEFORE timelock expiry MUST revert
    let mut fin_pl = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_pl.extend_from_slice(&pid1.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 21, t_after_vote + DAY_MS, 0, fin_pl.clone(),
    ).await;
    assert!(!r.status.is_success(), "cannot finalize before timelock");

    let t_award = t_after_vote + 3 * DAY_MS + 1_000;
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 22, t_award, 0, fin_pl,
    ).await;
    assert!(r.status.is_success(), "finalizeAndAward failed: {:?}", r.status);

    // 9. Per-Grant Vesting + Real Honeypot Shielded Payout Decryption!
    // At award (before 30d cliff): 20% upfront = 2,000 FORT claimable immediately!
    let mut claim_pl = fip4_selector("claimGrantVested(u64)").to_vec();
    claim_pl.extend_from_slice(&pid1.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 23, t_award + 1_000, 0, claim_pl.clone(),
    ).await;
    let VmStatus::Success(out) = &r.status else { panic!("upfront claim failed: {:?}", r.status) };
    assert_eq!(decode_u128(out), 2_000 * FORT);
    assert_eq!(r.emitted_value_total, 2_000 * FORT);

    // Decrypt the emitted ML-KEM-768 shielded note using Alice's Honeypot-compatible ShieldedWallet!
    let new_notes = &r.write_batch.as_ref().unwrap().new_notes;
    assert_eq!(new_notes.len(), 1);
    let decrypted = alice_wallet
        .try_open_note(&new_notes[0].0, &new_notes[0].1)
        .expect("Alice's Honeypot wallet MUST decrypt and verify the shielded grant payout note");
    assert_eq!(decrypted.value, 2_000 * FORT);
    assert_eq!(decrypted.asset_id, NATIVE_FORT_ASSET_ID);
    assert_eq!(&decrypted.memo[..13], b"FIP-116 Grant");

    // Advance to cliff + 60d (50% of 120d linear portion -> 6,000 FORT time-vested),
    // but milestone 1 not yet approved -> claimable is 0!
    let t_mid = t_award + 30 * DAY_MS + 60 * DAY_MS;
    let mut c_view = fip4_selector("claimableGrant(u64)").to_vec();
    c_view.extend_from_slice(&pid1.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 24, t_mid, 0, c_view.clone(),
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("claimable view failed") };
    assert_eq!(decode_u128(&out), 0, "milestone gate must hold funds before milestone approval");

    // Alice CANNOT self-approve her own milestone; 2 reviewers (Carol + Grexie) + 7d challenge window unlock it!
    let mut ms_pl = fip4_selector("approveMilestone(u64)").to_vec();
    ms_pl.extend_from_slice(&pid1.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 25, t_mid, 0, ms_pl.clone(),
    ).await;
    assert!(!r.status.is_success(), "grantee cannot self-approve milestone");

    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 26, t_mid, 0, ms_pl.clone(),
    ).await;
    assert!(r.status.is_success(), "reviewer 1 approveMilestone(1) failed: {:?}", r.status);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 26, t_mid + 500, 0, ms_pl.clone(),
    ).await;
    assert!(r.status.is_success(), "reviewer 2 approveMilestone(1) failed: {:?}", r.status);

    // After 7d challenge window: 1/2 milestones approved -> msCap = 5,000 FORT; already claimed 2,000 -> 3,000 FORT claimable!
    let t_ms1_ready = t_mid + 7 * DAY_MS + 1_000;
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 27, t_ms1_ready, 0, claim_pl.clone(),
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("mid claim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 3_000 * FORT);

    // Approve milestone 2 (2 reviewers + 7d challenge window) & advance past full 150d -> claim final 5,000 FORT!
    let t_end = t_award + 155 * DAY_MS;
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 28, t_end, 0, ms_pl.clone(),
    ).await;
    assert!(r.status.is_success());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 28, t_end + 500, 0, ms_pl,
    ).await;
    assert!(r.status.is_success());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 29, t_end + 7 * DAY_MS + 1_000, 0, claim_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("final claim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 5_000 * FORT);

    // 10. Test Pool 4 (5% Sponsored Transaction Pool) + Smart Contract Sponsorship Registry + Clawback!
    let dapp_contract = sha3_256(b"honeypot-onboarding-dapp");
    let mut sp_pl = fip4_selector(
        "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
    )
    .to_vec();
    sp_pl.push(4u8); // Pool 4 Sponsored Transactions
    push_str(&mut sp_pl, "Honeypot Zero-FORT Onboarding Sponsorship");
    push_str(&mut sp_pl, "https://grants.fortitude.grexie.com/specs/2");
    sp_pl.extend_from_slice(&sha3_256(b"sponsor-spec"));
    sp_pl.extend_from_slice(&(5_000 * FORT).to_le_bytes());
    sp_pl.extend_from_slice(&0u16.to_le_bytes()); // 0% upfront (non-extractable)
    sp_pl.extend_from_slice(&0u64.to_le_bytes());
    sp_pl.extend_from_slice(&(60 * DAY_MS).to_le_bytes()); // 60d sponsorship grant validity
    sp_pl.push(1u8);
    sp_pl.extend_from_slice(&dapp_contract);
    sp_pl.extend_from_slice(&(100_000_000_000u128).to_le_bytes()); // maxFeePerTx
    sp_pl.extend_from_slice(&(100 * FORT).to_le_bytes()); // maxSpendPerEpoch
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 30, t_end + 2_000, 0, sp_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("pool 4 submit failed: {:?}", r.status) };
    let pid2 = decode_u64(&out);
    assert_eq!(pid2, 2);

    // Grexie (Initial Grant Authority) ratifies Pool 4 sponsorship grant during bootstrap
    let mut auth_aw = fip4_selector("authorityAwardGrant(u64)").to_vec();
    auth_aw.extend_from_slice(&pid2.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 31, t_end + 3_000, 0, auth_aw,
    ).await;
    assert!(r.status.is_success(), "authorityAwardGrant failed: {:?}", r.status);

    // Pool 4 is STRICTLY NON-EXTRACTABLE: claimGrantVested MUST revert!
    let mut bad_claim = fip4_selector("claimGrantVested(u64)").to_vec();
    bad_claim.extend_from_slice(&pid2.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 32, t_end + 4_000, 0, bad_claim,
    ).await;
    assert!(!r.status.is_success(), "Pool 4 sponsored funds MUST NOT be withdrawable");

    // Record 1,000 FORT usage, then bridge remaining 4,000 FORT to L1 FIP-103 Sponsor Registry (`DAO-001`)!
    let mut rec_use = fip4_selector("recordSponsoredUsage(bytes32,uint128)").to_vec();
    rec_use.extend_from_slice(&dapp_contract);
    rec_use.extend_from_slice(&(1_000 * FORT).to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 33, t_end + 5_000, 0, rec_use,
    ).await;
    assert!(r.status.is_success());

    let sponsor_id = sha3_256(b"fort:fip116:honeypot-sponsor-1");
    let mut bridge_pl = fip4_selector("bridgePool4ToL1(bytes32,bytes32)").to_vec();
    bridge_pl.extend_from_slice(&dapp_contract);
    bridge_pl.extend_from_slice(&sponsor_id);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 33, t_end + 6_000, 0, bridge_pl,
    ).await;
    assert!(r.status.is_success(), "bridgePool4ToL1 FORT103F failed: {:?}", r.status);
    assert_eq!(r.sponsor_custody_funded, 4_000 * FORT);
    let l1_sponsor = provider
        .get_sponsor_budget(&sponsor_id)
        .unwrap()
        .expect("L1 sponsor budget must be funded via FORT103F precompile");
    let l1_meta = provider
        .get_sponsor_budget_meta(&sponsor_id)
        .unwrap()
        .expect("L1 sponsor meta must be persisted via FORT103F precompile");
    assert_eq!(l1_sponsor.remaining_budget, 4_000 * FORT);
    assert_eq!(l1_meta.funder_contract, Some(dao_addr));
    assert_eq!(l1_meta.target_contract, Some(Address(dapp_contract)));

    // Advance past 60d expiry -> reclaimExpiredSponsorship invokes FORT103R and reclaims all 4,000 FORT to Pool 4!
    let mut reclaim_pl = fip4_selector("reclaimExpiredSponsorship(bytes32)").to_vec();
    reclaim_pl.extend_from_slice(&dapp_contract);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 34, t_end + 61 * DAY_MS, 0, reclaim_pl,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("reclaim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 4_000 * FORT, "unused 4,000 FORT must return to Pool 4 via FORT103R");
    assert_eq!(r.sponsor_custody_reclaimed, 4_000 * FORT);
    assert_eq!(provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget, 0);

    // 11. Disable bootstrap mode permanently -> Grexie can NO LONGER bypass timelock voting!
    let dis_pl = fip4_selector("enablePermissionlessDaoMode()").to_vec();
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 35, t_end + 62 * DAY_MS, 0, dis_pl,
    ).await;
    assert!(r.status.is_success());

    let mut auth_again = fip4_selector("authorityAwardGrant(u64)").to_vec();
    auth_again.extend_from_slice(&pid2.to_le_bytes());
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 36, t_end + 63 * DAY_MS, 0, auth_again,
    ).await;
    assert!(!r.status.is_success(), "bootstrap authorityAwardGrant must fail permanently after handover");
}

#[tokio::test]
async fn fip116_grants_dao_adversarial_veto_quarterly_cap_revocation_and_decay() {
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    let vm = FortVm::with_v13_defaults().unwrap();
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch
        .code
        .insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(
        dao_addr,
        Account {
            balance: 0,
            code_hash: Some(prepared.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let applicant = [0x55u8; 32];
    let minority_vetoer = [0x66u8; 32];
    let majority_voter = [0x77u8; 32];
    let t0: u64 = 1_900_000_000_000;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    // Fund Pool 2 (Community Adoption) with 20,000 FORT & set 90-day quarterly cap = 8,000 FORT
    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(2u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 20_000 * FORT, fp).await.status.is_success());
    let mut qcap = fip4_selector("setPoolQuarterlyCap(u8,uint128)").to_vec();
    qcap.push(2u8);
    qcap.extend_from_slice(&(8_000 * FORT).to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3, t0, 0, qcap).await.status.is_success());

    // Register applicant (`d == bytes32(0)` required)
    let w = ShieldedWallet::generate().unwrap();
    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let mut reg = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut reg, "builder");
    push_str(&mut reg, "https://builder.example");
    reg.extend_from_slice(&[0u8; 32]);
    reg.extend_from_slice(&pay.spend_pk);
    push_bytes(&mut reg, &pay.viewing_ek);
    reg.extend_from_slice(&csum);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 4, t0, 0, reg).await.status.is_success());

    // Total voting power: grexie (10k) + majority (50k) + minority_vetoer (40k) = 100k (minority = 40% > 1/3!)
    for (who, units, h) in [(majority_voter, 5u64, 5u64), (minority_vetoer, 4u64, 6u64)] {
        let mut pl = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&who);
        pl.extend_from_slice(&10_000u16.to_le_bytes());
        pl.extend_from_slice(&units.to_le_bytes());
        pl.extend_from_slice(&0u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, h, t0, 0, pl).await.status.is_success());
    }

    // Proposal #1: 5,000 FORT -> majority votes YES -> queued -> minority (>1/3) VETOES!
    let make_prop = |amt: u128| {
        let mut pl = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
        pl.push(2u8);
        push_str(&mut pl, "Community Grant");
        push_str(&mut pl, "https://grants.fortitude.grexie.com/p");
        pl.extend_from_slice(&sha3_256(b"p"));
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&1000u16.to_le_bytes());
        pl.extend_from_slice(&(10 * DAY_MS).to_le_bytes());
        pl.extend_from_slice(&(90 * DAY_MS).to_le_bytes());
        pl.push(1u8);
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&0u128.to_le_bytes());
        pl.extend_from_slice(&0u128.to_le_bytes());
        pl
    };
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 7, t0 + 1_000, 0, make_prop(5_000 * FORT)).await.status else { panic!() };
    let p1 = decode_u64(&out);
    let mut v1 = fip4_selector("castVote(u64,u8)").to_vec();
    v1.extend_from_slice(&p1.to_le_bytes());
    v1.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 8, t0 + 2_000, 0, v1).await.status.is_success());
    let mut q1 = fip4_selector("queueProposal(u64)").to_vec();
    q1.extend_from_slice(&p1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 9, t0 + 3 * DAY_MS, 0, q1).await.status.is_success());

    // Minority (40% > 33.33%) vetoes during timelock -> cancels proposal!
    let mut veto_pl = fip4_selector("vetoProposal(u64)").to_vec();
    veto_pl.extend_from_slice(&p1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, minority_vetoer, 10, t0 + 4 * DAY_MS, 0, veto_pl).await.status.is_success());
    let mut fin1 = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin1.extend_from_slice(&p1.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 11, t0 + 10 * DAY_MS, 0, fin1).await.status.is_success());

    // Proposal #2: 9,000 FORT exceeds Pool 2 quarterly cap (8,000 FORT) -> award MUST revert!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 12, t0 + 11 * DAY_MS, 0, make_prop(9_000 * FORT)).await.status else { panic!() };
    let p2 = decode_u64(&out);
    let mut aw2 = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw2.extend_from_slice(&p2.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 13, t0 + 11 * DAY_MS, 0, aw2).await.status.is_success());

    // Proposal #3: 6,000 FORT awarded, then revoked with fraudSlash=true -> reclaims all 6,000 FORT & blocks future proposals!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 14, t0 + 12 * DAY_MS, 0, make_prop(6_000 * FORT)).await.status else { panic!() };
    let p3 = decode_u64(&out);
    let mut aw3 = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw3.extend_from_slice(&p3.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 15, t0 + 12 * DAY_MS, 0, aw3).await.status.is_success());

    let mut rev3 = fip4_selector("revokeGrant(u64,bool)").to_vec();
    rev3.extend_from_slice(&p3.to_le_bytes());
    rev3.push(1u8); // fraudSlash = true
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 16, t0 + 13 * DAY_MS, 0, rev3).await.status.is_success());

    // Pool 2 available balance fully restored to 20,000 FORT!
    let mut pa = fip4_selector("poolAvailable(u8)").to_vec();
    pa.push(2u8);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 17, t0 + 13 * DAY_MS, 0, pa).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 20_000 * FORT);

    // Fraud-slashed applicant CANNOT submit another proposal!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 18, t0 + 14 * DAY_MS, 0, make_prop(1_000 * FORT)).await.status.is_success());

    // Freshness decay check: after 135 days (45d into 90d decay), majority_voter (50,000 base) decays to 25,000; after 180d -> 0!
    let mut ep = fip4_selector("effectiveVotingPower(tag32)").to_vec();
    ep.extend_from_slice(&majority_voter);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 19, t0 + 135 * DAY_MS, 0, ep.clone()).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 25_000, "reputation must decay linearly to 50% at 135 days");
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 20, t0 + 180 * DAY_MS, 0, ep).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 0, "stale reputation must decay cleanly to 0 at 180 days");
}
