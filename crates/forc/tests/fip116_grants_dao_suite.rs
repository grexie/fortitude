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
    fip4_selector, sha3_256, Address, EncryptedNote, PqKeypair, ShieldedWallet, SigAlg,
    NATIVE_FORT_ASSET_ID,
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
    let mut pre = Vec::with_capacity(15 + 1 + 32 + viewing_ek.len());
    pre.extend_from_slice(b"fort:forts3:v1:");
    pre.push(fort_crypto::KEM_ALG_ML_KEM_1024);
    pre.extend_from_slice(spend_pk);
    pre.extend_from_slice(viewing_ek);
    let h = sha3_256(&pre);
    [h[0], h[1], h[2], h[3]]
}

fn encode_claim_sealed(wallet: &ShieldedWallet, pid: u64, amount: u128) -> Vec<u8> {
    let addr = wallet.payment_address();
    let (note, enc) = EncryptedNote::seal(&addr, amount, NATIVE_FORT_ASSET_ID, b"FIP-116 Grant")
        .expect("seal FIP-115 grant output with OS CSPRNG");
    let mut env = Vec::with_capacity(1813);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.push(enc.kem_alg);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1813);
    let mut pl = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    pl.extend_from_slice(&pid.to_le_bytes());
    pl.extend_from_slice(&amount.to_le_bytes());
    push_bytes(&mut pl, &env);
    pl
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

    // 9. Per-Grant Vesting + Real Honeypot Confidential Caller-Sealed Payout Decryption (`PRIVACY-001`)!
    // At award (before 30d cliff): 20% upfront = 2,000 FORT claimable immediately!
    let claim_pl_1 = encode_claim_sealed(&alice_wallet, pid1, 2_000 * FORT);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 23, t_award + 1_000, 0, claim_pl_1,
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
    let claim_pl_2 = encode_claim_sealed(&alice_wallet, pid1, 3_000 * FORT);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 27, t_ms1_ready, 0, claim_pl_2,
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
    let claim_pl_3 = encode_claim_sealed(&alice_wallet, pid1, 5_000 * FORT);
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 29, t_end + 7 * DAY_MS + 1_000, 0, claim_pl_3,
    ).await;
    let VmStatus::Success(out) = r.status else { panic!("final claim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 5_000 * FORT);

    // 10. Test Pool 4 (2% Sponsored Transaction Pool) + Smart Contract Sponsorship Registry + Clawback!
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
    let bad_claim = encode_claim_sealed(&alice_wallet, pid2, 1 * FORT);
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

/// `DAO-006` + `DAO-003`: 400-day post-genesis continuity regression test.
/// Verifies that after bootstrap sunset (180d) and well past day 360 (at day 400+):
/// - Active voters/reviewers preserve standing via `refreshMyActivity()` / participation renewal.
/// - DAO governance can onboard new voters & reviewers post-bootstrap via `proposeGovAction` + `govUpdateReputation`
///   while the retired bootstrap authority cannot unilaterally call `setReputation`.
/// - At day 400 past genesis, eligible voters STILL vote and reviewers STILL approve a 1-milestone grant
///   (which CANNOT skip milestone review even with 0% upfront and 0 vesting).
#[tokio::test]
async fn fip116_dao006_400_day_post_genesis_governance_and_milestone_continuity() {
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    assert!(
        compiled.component_wasm.len() <= 65_536 && compiled.solid_bytes.len() <= 65_536,
        "FortitudeGrantsDAO must fit <= 64 KiB (wasm={}B, solid={}B)",
        compiled.component_wasm.len(),
        compiled.solid_bytes.len()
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
    let dave = [0x44u8; 32];
    let newcomer = [0x55u8; 32];
    let t0: u64 = 1_900_000_000_000;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 50_000 * FORT, fp).await.status.is_success());

    // Register Alice (grantee)
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let alice_pay = alice_wallet.payment_address();
    let alice_csum = forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek);
    let mut reg = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut reg, "alice.longterm");
    push_str(&mut reg, "https://alice.example");
    reg.extend_from_slice(&[0u8; 32]);
    reg.extend_from_slice(&alice_pay.spend_pk);
    push_bytes(&mut reg, &alice_pay.viewing_ek);
    reg.extend_from_slice(&alice_csum);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    // Seed Bob, Carol, Dave as active voters + reviewers during bootstrap
    for (i, who) in [bob, carol, dave].iter().enumerate() {
        let mut pl = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
        pl.extend_from_slice(who);
        pl.extend_from_slice(&10_000u16.to_le_bytes());
        pl.extend_from_slice(&3u64.to_le_bytes());
        pl.extend_from_slice(&8_000u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4 + i as u64, t0, 0, pl).await.status.is_success());
    }

    // Retire bootstrap authority cleanly at day 10
    assert!(
        vm_call_with_value(
            &vm,
            &provider,
            dao_addr,
            prepared.code_hash,
            &prepared.component_bytes,
            grexie,
            10,
            t0 + 10 * DAY_MS,
            0,
            fip4_selector("enablePermissionlessDaoMode()").to_vec()
        )
        .await
        .status
        .is_success()
    );

    // Active participants renew standing at day 120, day 240, and day 350 (well past 180d sunset!)
    let refresh_sel = fip4_selector("refreshMyActivity()").to_vec();
    for (step, day) in [120u64, 240u64, 350u64].iter().enumerate() {
        let ts = t0 + day * DAY_MS;
        for (j, who) in [bob, carol, dave].iter().enumerate() {
            let r = vm_call_with_value(
                &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *who, 20 + (step * 10 + j) as u64, ts, 0, refresh_sel.clone(),
            ).await;
            assert!(r.status.is_success(), "active participant refresh at day {day} failed: {:?}", r.status);
        }
        // Unranked newcomer MUST NOT be able to fabricate standing via refreshMyActivity()
        assert!(
            !vm_call_with_value(
                &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, newcomer, 25 + step as u64, ts, 0, refresh_sel.clone(),
            ).await.status.is_success()
        );
    }

    // Retired authority STILL cannot call setReputation post-bootstrap!
    let mut bad_rep = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
    bad_rep.extend_from_slice(&newcomer);
    bad_rep.extend_from_slice(&10_000u16.to_le_bytes());
    bad_rep.extend_from_slice(&2u64.to_le_bytes());
    bad_rep.extend_from_slice(&8_000u16.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 60, t0 + 365 * DAY_MS, 0, bad_rep)
            .await
            .status
            .is_success(),
        "retired authority must never update reputation post-bootstrap"
    );

    // At day 365, DAO onboards `newcomer` via passed & timelocked `proposeGovAction` + `govUpdateReputation`!
    let t_365 = t0 + 365 * DAY_MS;
    let mut gov_prop = fip4_selector("proposeGovAction(u8,tag32,u16,u64,u16)").to_vec();
    gov_prop.push(1u8); // kind = 1 (updateReputation)
    gov_prop.extend_from_slice(&newcomer);
    gov_prop.extend_from_slice(&10_000u16.to_le_bytes());
    gov_prop.extend_from_slice(&2u64.to_le_bytes());
    gov_prop.extend_from_slice(&8_000u16.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 61, t_365, 0, gov_prop).await.status else {
        panic!("proposeGovAction failed");
    };
    let gov_id = decode_u64(&out);
    for (j, voter) in [bob, carol, dave].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&gov_id.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *voter, 62 + j as u64, t_365 + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&gov_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 66, t_365 + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut exec_gov = fip4_selector("govUpdateReputation(u64)").to_vec();
    exec_gov.extend_from_slice(&gov_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 67, t_365 + 7 * DAY_MS, 0, exec_gov).await.status.is_success());

    let mut ep_new = fip4_selector("effectiveVotingPower(tag32)").to_vec();
    ep_new.extend_from_slice(&newcomer);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 68, t_365 + 7 * DAY_MS, 0, ep_new).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 20_000, "DAO governance must onboard new voter post-bootstrap");

    // === DAY 400 POST-GENESIS ===
    // Alice submits a 1-milestone grant with 0% upfront and 0 vesting!
    let t_400 = t0 + 400 * DAY_MS;
    let mut sub = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub.push(1u8);
    push_str(&mut sub, "Day 400 Post-Genesis Grant");
    push_str(&mut sub, "https://grants.fortitude.grexie.com/day400");
    sub.extend_from_slice(&sha3_256(b"day400"));
    sub.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    sub.extend_from_slice(&0u16.to_le_bytes()); // 0% upfront
    sub.extend_from_slice(&0u64.to_le_bytes()); // 0 cliff
    sub.extend_from_slice(&0u64.to_le_bytes()); // 0 vesting
    sub.push(1u8); // 1 milestone — MUST STILL require milestone review (DAO-003)!
    sub.extend_from_slice(&[0u8; 32]);
    sub.extend_from_slice(&0u128.to_le_bytes());
    sub.extend_from_slice(&0u128.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 70, t_400, 0, sub).await.status else {
        panic!("submitProposal at day 400 failed");
    };
    let pid = decode_u64(&out);

    // At day 400, eligible voters `bob` AND `newcomer` STILL vote!
    for (j, voter) in [bob, newcomer].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1u8);
        let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *voter, 71 + j as u64, t_400 + 1_000, 0, vp).await;
        assert!(r.status.is_success(), "DAO-006: eligible voter MUST still vote at day 400: {:?}", r.status);
    }

    // Queue + finalize award at day 406
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 74, t_400 + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 75, t_400 + 7 * DAY_MS, 0, fin).await.status.is_success());

    // DAO-003: Even with 1 milestone, 0% upfront, 0 cliff, 0 vesting -> claimable is 0 BEFORE milestone approval!
    let clm = encode_claim_sealed(&alice_wallet, pid, 10_000 * FORT);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 76, t_400 + 8 * DAY_MS, 0, clm.clone()).await.status.is_success(),
        "DAO-003: 1-milestone grant MUST NOT skip milestone review!"
    );

    // At day 408+, active reviewers `carol` and `newcomer` STILL approve milestone 1!
    let mut ms = fip4_selector("approveMilestone(u64)").to_vec();
    ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 77, t_400 + 8 * DAY_MS, 0, ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, newcomer, 78, t_400 + 8 * DAY_MS + 1_000, 0, ms).await.status.is_success());

    // After 7-day challenge window, Alice claims the full 10,000 FORT!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 79, t_400 + 16 * DAY_MS, 0, clm).await.status else {
        panic!("claim after day-400 milestone approval failed");
    };
    assert_eq!(decode_u128(&out), 10_000 * FORT);
}

/// `DAO-001` & `DAO-003`: Verifies bootstrap moderator sunset expiry, queued gov-param clearing on `_ret()`,
/// strict per-voter bootstrap weight cap, DAO-governed moderator appoint/revoke, and milestone challenge
/// single-reset + governance escalation (preventing infinite challenge resets by a 4% holder).
#[tokio::test]
async fn fip116_dao001_and_dao003_moderator_expiry_queued_gov_clear_voter_cap_and_challenge_cap() {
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
    let alice = [0x11u8; 32];
    let spammer = [0x99u8; 32];
    let boot_mod = [0xB1u8; 32];
    let dao_mod = [0xB2u8; 32];
    let voters = [[0x21u8; 32], [0x22u8; 32], [0x23u8; 32], [0x24u8; 32], [0x25u8; 32]];
    let t0: u64 = 1_900_000_000_000;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 50_000 * FORT, fp).await.status.is_success());

    // DAO-001: Bootstrap authority CANNOT self-boost its own weight OR mint >10 units for a sockpuppet!
    let mut self_boost = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
    self_boost.extend_from_slice(&grexie);
    self_boost.extend_from_slice(&10_000u16.to_le_bytes());
    self_boost.extend_from_slice(&5u64.to_le_bytes());
    self_boost.extend_from_slice(&10_000u16.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3, t0, 0, self_boost).await.status.is_success());

    let mut huge_sock = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
    huge_sock.extend_from_slice(&voters[0]);
    huge_sock.extend_from_slice(&10_000u16.to_le_bytes());
    huge_sock.extend_from_slice(&100u64.to_le_bytes());
    huge_sock.extend_from_slice(&0u16.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4, t0, 0, huge_sock).await.status.is_success());

    // Seed 5 voters (2 units each -> 6 voters incl. grexie = 110k total); then trying to give voter[4] 10 units (>20%) MUST revert!
    for (i, v) in voters.iter().enumerate() {
        let mut pl = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
        pl.extend_from_slice(v);
        pl.extend_from_slice(&10_000u16.to_le_bytes());
        pl.extend_from_slice(&2u64.to_le_bytes());
        pl.extend_from_slice(&8_000u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5 + i as u64, t0, 0, pl).await.status.is_success());
    }
    let mut over_cap = fip4_selector("setReputation(tag32,u16,u64,u16)").to_vec();
    over_cap.extend_from_slice(&voters[4]);
    over_cap.extend_from_slice(&10_000u16.to_le_bytes());
    over_cap.extend_from_slice(&10u64.to_le_bytes());
    over_cap.extend_from_slice(&8_000u16.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 11, t0, 0, over_cap).await.status.is_success(),
        "DAO-001: bootstrap setReputation exceeding 20% single-voter cap when >=5 voters exist MUST revert"
    );

    // DAO-001: Appoint bootstrap moderator + queue a backdoor governance param right before retiring!
    let mut sm = fip4_selector("setModerator(tag32,bool)").to_vec();
    sm.extend_from_slice(&boot_mod);
    sm.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 12, t0, 0, sm).await.status.is_success());

    let mut is_bm = fip4_selector("isModerator(tag32)").to_vec();
    is_bm.extend_from_slice(&boot_mod);
    assert_eq!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 12, t0, 0, is_bm.clone()).await.status, VmStatus::Success(vec![1]));

    let mut qgov = fip4_selector("setGovernanceParams(u64,u64,u16,u16)").to_vec();
    qgov.extend_from_slice(&(1 * DAY_MS).to_le_bytes());
    qgov.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    qgov.extend_from_slice(&8000u16.to_le_bytes()); // hostile 80% quorum
    qgov.extend_from_slice(&9000u16.to_le_bytes()); // hostile 90% approval
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 13, t0, 0, qgov).await.status.is_success());

    // Retire bootstrap authority -> MUST cancel queued gov params AND expire boot_mod!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 14, t0 + 1_000, 0, fip4_selector("enablePermissionlessDaoMode()").to_vec()).await.status.is_success());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 15, t0 + 5 * DAY_MS, 0, fip4_selector("executeGovernanceParams()").to_vec()).await.status.is_success(),
        "DAO-001: queued governance param change MUST be cleared on retirement"
    );
    assert_eq!(
        vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 15, t0 + 5 * DAY_MS, 0, is_bm).await.status,
        VmStatus::Success(vec![0]),
        "DAO-001: bootstrap-appointed moderator MUST expire at bootstrap sunset"
    );
    let mut bl = fip4_selector("setProposalBlacklist(tag32,bool)").to_vec();
    bl.extend_from_slice(&spammer);
    bl.push(1u8);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, boot_mod, 16, t0 + 5 * DAY_MS, 0, bl.clone()).await.status.is_success(),
        "DAO-001: expired bootstrap moderator MUST NOT retain blacklist power"
    );

    // DAO governance appoints `dao_mod` post-bootstrap -> can blacklist -> DAO revokes `dao_mod` -> can no longer blacklist!
    let t_mod = t0 + 6 * DAY_MS;
    let mut app_mod = fip4_selector("proposeGovAction(u8,tag32,u16,u64,u16)").to_vec();
    app_mod.push(2u8);
    app_mod.extend_from_slice(&dao_mod);
    app_mod.extend_from_slice(&1u16.to_le_bytes());
    app_mod.extend_from_slice(&0u64.to_le_bytes());
    app_mod.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 17, t_mod, 0, app_mod).await.status else { panic!() };
    let mid1 = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&mid1.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 18 + j as u64, t_mod + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&mid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 21, t_mod + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut eg = fip4_selector("govUpdateReputation(u64)").to_vec();
    eg.extend_from_slice(&mid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 22, t_mod + 7 * DAY_MS, 0, eg).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dao_mod, 23, t_mod + 7 * DAY_MS, 0, bl).await.status.is_success());

    // DAO-003: Milestone challenge cap (at most 1 challenge per challenger AND 1 reset total -> 2nd challenge escalates to DAO vote!)
    let w = ShieldedWallet::generate().unwrap();
    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let mut reg = fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    push_str(&mut reg, "alice.ms");
    push_str(&mut reg, "https://alice.example");
    reg.extend_from_slice(&[0u8; 32]);
    reg.extend_from_slice(&pay.spend_pk);
    push_bytes(&mut reg, &pay.viewing_ek);
    reg.extend_from_slice(&csum);
    let t_ms = t_mod + 8 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 24, t_ms, 0, reg).await.status.is_success());

    let mut sub = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub.push(1u8);
    push_str(&mut sub, "Disputed Milestone Grant");
    push_str(&mut sub, "https://grants.fortitude.grexie.com/dispute");
    sub.extend_from_slice(&sha3_256(b"disp"));
    sub.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    sub.extend_from_slice(&0u16.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.push(1u8);
    sub.extend_from_slice(&[0u8; 32]);
    sub.extend_from_slice(&0u128.to_le_bytes());
    sub.extend_from_slice(&0u128.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 25, t_ms, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 26 + j as u64, t_ms + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 29, t_ms + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 30, t_ms + 7 * DAY_MS, 0, fin).await.status.is_success());

    let t_rev = t_ms + 8 * DAY_MS;
    let mut app_ms = fip4_selector("approveMilestone(u64)").to_vec();
    app_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 31, t_rev, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 32, t_rev, 0, app_ms.clone()).await.status.is_success());

    // Challenge #1 by voters[2] succeeds (reset #1, ep = 1)
    let mut ch_ms = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 33, t_rev + DAY_MS, 0, ch_ms.clone()).await.status.is_success());

    // Reviewers re-approve once
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 34, t_rev + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 35, t_rev + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());

    // Same challenger voters[2] CANNOT infinitely reset -> REVERTS!
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 36, t_rev + 3 * DAY_MS, 0, ch_ms.clone()).await.status.is_success(),
        "DAO-003: same challenger MUST NOT reset milestone window a second time"
    );

    // Distinct challenger voters[3] challenges -> escalates to binding DAO governance vote (disputeId = proposalCount)!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[3], 37, t_rev + 3 * DAY_MS, 0, ch_ms.clone()).await.status.is_success());
    let VmStatus::Success(pc_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 37, t_rev + 3 * DAY_MS, 0, fip4_selector("proposalCount()").to_vec()).await.status else { panic!() };
    let dispute_id = decode_u64(&pc_out);
    assert_eq!(dispute_id, pid + 1, "second challenge must escalate to a DAO dispute proposal");

    // While disputed (ep == 2), neither approveMilestone nor challengeMilestone can proceed!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 38, t_rev + 4 * DAY_MS, 0, app_ms).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[4], 38, t_rev + 4 * DAY_MS, 0, ch_ms).await.status.is_success());

    // DAO votes YES on dispute_id -> queues -> finalizes -> milestone 1 approved & Alice claims 10,000 FORT!
    let t_disp = t_rev + 3 * DAY_MS + 1_000;
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&dispute_id.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 39 + j as u64, t_disp, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&dispute_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 42, t_disp + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut fd = fip4_selector("finalizeAndAward(u64)").to_vec();
    fd.extend_from_slice(&dispute_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 43, t_disp + 7 * DAY_MS, 0, fd).await.status.is_success());

    let clm = encode_claim_sealed(&w, pid, 10_000 * FORT);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 44, t_disp + 7 * DAY_MS + 1_000, 0, clm).await.status else {
        panic!("Alice claim after DAO dispute affirmation failed");
    };
    assert_eq!(decode_u128(&out), 10_000 * FORT);
}
