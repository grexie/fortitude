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

use forc::{
    circuit::{PrivateBinding, PublicBinding},
    compile_for, CompileOutput, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, compute_fip103_sponsor_pop_digest, derive_fip103_sponsor_id, derive_tag40,
    fip4_selector, hash_bytes_to_koala_bytes32, sha3_256, Address, EncryptedNote,
    Fip114L2Witness, PqKeypair, ShieldedWallet, SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, u128_to_limbs5, KoalaDigest,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use p3_field::PrimeCharacteristicRing;
use std::collections::HashMap;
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

fn encode_register_participant(
    compiled_out: &CompileOutput,
    dao_addr: Address,
    chain_id: u64,
    wallet: &ShieldedWallet,
    caller_tag: [u8; 32],
    handle: &str,
    uri: &str,
    disp: [u8; 32],
    spend_pk: [u8; 32],
    viewing_ek: &[u8],
    csum: [u8; 4],
) -> Vec<u8> {
    let circ = compiled_out
        .circuits
        .iter()
        .find(|c| c.function_name == "registerParticipant")
        .expect("registerParticipant circuit missing");

    let mut priv_digests: HashMap<&str, KoalaDigest> = HashMap::new();
    priv_digests.insert("spendSk", bytes32_to_koala_hashed(&wallet.spend_key));
    priv_digests.insert("tagSalt", [PrimeCharacteristicRing::ZERO; 8]);

    let mut pub_digests: HashMap<&str, [u8; 32]> = HashMap::new();
    pub_digests.insert("s", spend_pk);
    pub_digests.insert("ct", caller_tag);
    pub_digests.insert("d", disp);
    let h_dig = hash_bytes_to_koala_bytes32(handle.as_bytes());
    let u_dig = hash_bytes_to_koala_bytes32(uri.as_bytes());
    let v_dig = hash_bytes_to_koala_bytes32(viewing_ek);
    pub_digests.insert("h", h_dig);
    pub_digests.insert("u", u_dig);
    pub_digests.insert("v", v_dig);

    let c_u32 = u32::from_le_bytes(csum);

    let max_wd = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::WitnessDigest { witness_idx, .. } => Some(*witness_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let mut w = Fip114L2Witness::default();
    w.digests = vec![[PrimeCharacteristicRing::ZERO; 8]; max_wd];
    for pb in &circ.private_bindings {
        match pb {
            PrivateBinding::InitReg { name, reg_idx } => {
                w.init_regs[*reg_idx as usize] = priv_digests[name.as_str()];
            }
            PrivateBinding::WitnessDigest { name, witness_idx } => {
                w.digests[*witness_idx as usize] = priv_digests[name.as_str()];
            }
            _ => panic!("unexpected private binding in registerParticipant: {pb:?}"),
        }
    }

    let mut pub_blocks = Vec::with_capacity(circ.public_bindings.len());
    for b in &circ.public_bindings {
        let dig = match b {
            PublicBinding::ContractAddress => bytes32_to_koala_hashed(dao_addr.as_bytes()),
            PublicBinding::CanonicalDigest { param_name } => {
                bytes32_to_koala_strict(&pub_digests[param_name.as_str()]).unwrap()
            }
            PublicBinding::HashedBytes32 { param_name } => {
                bytes32_to_koala_hashed(&pub_digests[param_name.as_str()])
            }
            PublicBinding::HashedDynamic { param_name } => {
                bytes32_to_koala_strict(&pub_digests[param_name.as_str()]).unwrap()
            }
            PublicBinding::ScalarU64Limbs { param_name } if param_name == "c" => {
                limbs5_pad8(u128_to_limbs5(u128::from(c_u32)))
            }
            other => panic!("unexpected public binding in registerParticipant: {other:?}"),
        };
        pub_blocks.push(dig);
    }

    let compiled_l2 = compile_l2_program(&circ.program).unwrap();
    let zk_proof = compiled_l2
        .prove_v2_for_protocol(&w, &pub_blocks, chain_id, dao_addr.as_bytes(), [0x5Au8; 32], 16)
        .expect("prove registerParticipant PoP");

    let mut pl =
        fip4_selector("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)")
            .to_vec();
    push_str(&mut pl, handle);
    push_str(&mut pl, uri);
    pl.extend_from_slice(&disp);
    pl.extend_from_slice(&spend_pk);
    push_bytes(&mut pl, viewing_ek);
    pl.extend_from_slice(&csum);
    pl.extend_from_slice(&caller_tag);
    pl.extend_from_slice(&(zk_proof.len() as u32).to_le_bytes());
    pl.extend_from_slice(&zk_proof);
    pl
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

    let genesis = sha3_256(b"fort:test:fip116:genesis:v1:");
    let vm = FortVm::with_v16_defaults()
        .unwrap()
        .with_chain_context(4314, genesis);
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
    let alice_wallet = ShieldedWallet::generate().expect("generate alice Honeypot wallet");
    let alice = alice_wallet.derive_caller_tag(&dao_addr, None);
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    let dave_unranked = [0x44u8; 32];
    let t0: u64 = 1_900_000_000_000;

    // 2. Initialize DAO on Maranaia Chain 4314 with explicit genesisHash via initWithGenesis
    let mut init_pl = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    init_pl.extend_from_slice(&4314u64.to_le_bytes()); // chainId
    init_pl.extend_from_slice(&genesis); // genesisHash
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

    // 4. Open registration with REAL Honeypot-compatible KoalaBear forts3: wallet for Alice (`DAO-003` + `DAO-007`)
    let alice_pay = alice_wallet.payment_address();
    let alice_csum = forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek);
    let alice_kp = PqKeypair::generate(SigAlg::MlDsa65).expect("ML-DSA-65 keypair");
    let mut addr_pre = Vec::with_capacity(13 + alice_kp.pubkey.len());
    addr_pre.extend_from_slice(b"fort:addr:v1:");
    addr_pre.extend_from_slice(&alice_kp.pubkey);
    let alice_display_bytes = sha3_256(&addr_pre);

    // Non-zero canonical display address in registerParticipant MUST revert
    let mut nonzero_disp = [0u8; 32];
    nonzero_disp[0] = 1;
    let bad_disp = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &alice_wallet,
        alice,
        "alice.dev",
        "https://github.com/alice",
        nonzero_disp,
        alice_pay.spend_pk,
        &alice_pay.viewing_ek,
        alice_csum,
    );
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 9, t0 + 1_500, 0, bad_disp,
    ).await;
    assert!(!r.status.is_success(), "unproven non-zero display address in registerParticipant must revert");

    // Bad checksum MUST revert
    let bad_csum = [alice_csum[0] ^ 0xFF, alice_csum[1], alice_csum[2], alice_csum[3]];
    let bad_reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &alice_wallet,
        alice,
        "alice.dev",
        "https://github.com/alice",
        [0u8; 32],
        alice_pay.spend_pk,
        &alice_pay.viewing_ek,
        bad_csum,
    );
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 10, t0 + 2_000, 0, bad_reg,
    ).await;
    assert!(!r.status.is_success(), "bad forts3 checksum must revert");

    // Valid registration with d == 0 + STARK PoP succeeds; attacker caller_tag front-run using Alice's proof MUST revert (`DAO-003`)!
    let reg_pl = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &alice_wallet,
        alice,
        "alice.dev",
        "https://github.com/alice",
        [0u8; 32],
        alice_pay.spend_pk,
        &alice_pay.viewing_ek,
        alice_csum,
    );
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 10, t0 + 2_000, 0, reg_pl.clone(),
    ).await;
    assert!(!r.status.is_success(), "DAO-003: attacker cannot register Alice's spend_pk under mismatched caller_tag");
    let r = vm_call_with_value(
        &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_000, 0, reg_pl,
    ).await;
    assert!(r.status.is_success(), "alice registration failed: {:?}", r.status);

    // DAO-007: Legacy v1 PoP without genesisHash MUST revert; v2 PoP bound to `genesisHash` succeeds!
    let mut pop_v1 = Vec::new();
    pop_v1.extend_from_slice(b"fort:grants:pop:v1:");
    pop_v1.extend_from_slice(&4314u64.to_le_bytes());
    pop_v1.extend_from_slice(dao_addr.as_bytes());
    pop_v1.extend_from_slice(&alice);
    pop_v1.extend_from_slice(&alice_display_bytes);
    let pop_v1_sig = alice_kp.sign(&sha3_256(&pop_v1)).unwrap();
    let mut bad_link_pl = fip4_selector("linkDisplayAddress(bytes32,bytes,bytes)").to_vec();
    bad_link_pl.extend_from_slice(&alice_display_bytes);
    push_bytes(&mut bad_link_pl, &alice_kp.pubkey);
    push_bytes(&mut bad_link_pl, &pop_v1_sig);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_050, 0, bad_link_pl).await.status.is_success(),
        "DAO-007: v1 PoP omitting genesisHash MUST revert"
    );

    let mut pop_pre = Vec::new();
    pop_pre.extend_from_slice(b"fort:grants:pop:v2:");
    pop_pre.extend_from_slice(&4314u64.to_le_bytes());
    pop_pre.extend_from_slice(&genesis);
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
    assert_eq!(
        out.as_slice(),
        &derive_tag40(alice, 4314, dao_addr),
        "display_addr must map back to Alice's tag40"
    );

    // 5. Grexie (Initial Grant Authority) grants reputation to Bob (3 units @ 100%) and Carol (2 units @ 80% + reviewer 80%)
    for (who, v_bps, units, rev_bps, h) in [
        (bob, 10_000u16, 3u64, 0u16, 13u64),
        (carol, 8_000u16, 2u64, 8_000u16, 14u64),
    ] {
        let mut pl = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&derive_tag40(who, 4314, dao_addr));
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
    let mut ep_pl = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep_pl.extend_from_slice(&derive_tag40(carol, 4314, dao_addr));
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

    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = derive_fip103_sponsor_id(&sponsor_kp.pubkey).unwrap();
    let pop_dg = compute_fip103_sponsor_pop_digest(
        4314,
        &genesis,
        &sponsor_id,
        dao_addr.as_bytes(),
        100_000_000_000u128,
        100 * FORT,
        Some(Address(dapp_contract)),
    );
    let sponsor_pop_sig = sponsor_kp.sign(&pop_dg).unwrap();
    let mut bad_bridge = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    bad_bridge.extend_from_slice(&dapp_contract);
    bad_bridge.extend_from_slice(&sponsor_id);
    push_bytes(&mut bad_bridge, &[]);
    push_bytes(&mut bad_bridge, &[]);
    assert!(
        !vm_call_with_value(
            &vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 33, t_end + 5_500, 0, bad_bridge,
        ).await.status.is_success(),
        "DAO-001: bridgePool4ToL1 without sponsor_id ML-DSA-65 PoP MUST revert"
    );

    let mut bridge_pl = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    bridge_pl.extend_from_slice(&dapp_contract);
    bridge_pl.extend_from_slice(&sponsor_id);
    push_bytes(&mut bridge_pl, &sponsor_kp.pubkey);
    push_bytes(&mut bridge_pl, &sponsor_pop_sig);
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
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let w = ShieldedWallet::generate().unwrap();
    let applicant = w.derive_caller_tag(&dao_addr, None);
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

    // Register applicant (`d == bytes32(0)` + STARK PoP required)
    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &w,
        applicant,
        "builder",
        "https://builder.example",
        [0u8; 32],
        pay.spend_pk,
        &pay.viewing_ek,
        csum,
    );
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 4, t0, 0, reg).await.status.is_success());

    // Total voting power: grexie (10k) + majority (50k) + minority_vetoer (40k) = 100k (minority = 40% > 1/3!)
    for (who, units, h) in [(majority_voter, 5u64, 5u64), (minority_vetoer, 4u64, 6u64)] {
        let mut pl = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&derive_tag40(who, 4314, dao_addr));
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
    let mut ep = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep.extend_from_slice(&derive_tag40(majority_voter, 4314, dao_addr));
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
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let alice = alice_wallet.derive_caller_tag(&dao_addr, None);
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
    let alice_pay = alice_wallet.payment_address();
    let alice_csum = forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &alice_wallet,
        alice,
        "alice.longterm",
        "https://alice.example",
        [0u8; 32],
        alice_pay.spend_pk,
        &alice_pay.viewing_ek,
        alice_csum,
    );
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    // Seed Bob, Carol, Dave as active voters + reviewers during bootstrap
    for (i, who) in [bob, carol, dave].iter().enumerate() {
        let mut pl = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&derive_tag40(*who, 4314, dao_addr));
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
    let mut bad_rep = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
    bad_rep.extend_from_slice(&derive_tag40(newcomer, 4314, dao_addr));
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
    let mut gov_prop = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    gov_prop.push(1u8); // kind = 1 (updateReputation)
    gov_prop.extend_from_slice(&derive_tag40(newcomer, 4314, dao_addr));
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

    let mut ep_new = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep_new.extend_from_slice(&derive_tag40(newcomer, 4314, dao_addr));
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
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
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
    let mut self_boost = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
    self_boost.extend_from_slice(&derive_tag40(grexie, 4314, dao_addr));
    self_boost.extend_from_slice(&10_000u16.to_le_bytes());
    self_boost.extend_from_slice(&5u64.to_le_bytes());
    self_boost.extend_from_slice(&10_000u16.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3, t0, 0, self_boost).await.status.is_success());

    let mut huge_sock = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
    huge_sock.extend_from_slice(&derive_tag40(voters[0], 4314, dao_addr));
    huge_sock.extend_from_slice(&10_000u16.to_le_bytes());
    huge_sock.extend_from_slice(&100u64.to_le_bytes());
    huge_sock.extend_from_slice(&0u16.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4, t0, 0, huge_sock).await.status.is_success());

    // Seed 5 voters (2 units each -> 6 voters incl. grexie = 110k total); then trying to give voter[4] 10 units (>20%) MUST revert!
    for (i, v) in voters.iter().enumerate() {
        let mut pl = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        pl.extend_from_slice(&derive_tag40(*v, 4314, dao_addr));
        pl.extend_from_slice(&10_000u16.to_le_bytes());
        pl.extend_from_slice(&2u64.to_le_bytes());
        pl.extend_from_slice(&8_000u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5 + i as u64, t0, 0, pl).await.status.is_success());
    }
    let mut over_cap = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
    over_cap.extend_from_slice(&derive_tag40(voters[4], 4314, dao_addr));
    over_cap.extend_from_slice(&10_000u16.to_le_bytes());
    over_cap.extend_from_slice(&10u64.to_le_bytes());
    over_cap.extend_from_slice(&8_000u16.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 11, t0, 0, over_cap).await.status.is_success(),
        "DAO-001: bootstrap setReputation exceeding 20% single-voter cap when >=5 voters exist MUST revert"
    );

    // DAO-001: Appoint bootstrap moderator + queue a backdoor governance param right before retiring!
    let mut sm = fip4_selector("setModerator(tag40,bool)").to_vec();
    sm.extend_from_slice(&derive_tag40(boot_mod, 4314, dao_addr));
    sm.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 12, t0, 0, sm).await.status.is_success());

    let mut is_bm = fip4_selector("isModerator(tag40)").to_vec();
    is_bm.extend_from_slice(&derive_tag40(boot_mod, 4314, dao_addr));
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
    let mut bl = fip4_selector("setProposalBlacklist(tag40,bool)").to_vec();
    bl.extend_from_slice(&derive_tag40(spammer, 4314, dao_addr));
    bl.push(1u8);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, boot_mod, 16, t0 + 5 * DAY_MS, 0, bl.clone()).await.status.is_success(),
        "DAO-001: expired bootstrap moderator MUST NOT retain blacklist power"
    );

    // DAO governance appoints `dao_mod` post-bootstrap -> can blacklist -> DAO revokes `dao_mod` -> can no longer blacklist!
    let t_mod = t0 + 6 * DAY_MS;
    let mut app_mod = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    app_mod.push(2u8);
    app_mod.extend_from_slice(&derive_tag40(dao_mod, 4314, dao_addr));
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
    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &w,
        alice,
        "alice.ms",
        "https://alice.example",
        [0u8; 32],
        pay.spend_pk,
        &pay.viewing_ek,
        csum,
    );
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

/// `DAO-001`: Pool 4 `award -> bridge -> expire -> reclaim (including lr > rm L1 surplus) -> renewal`
/// on the SAME `target_contract` and SAME `sponsor_id`.
#[tokio::test]
async fn fip116_dao001_pool4_expire_reclaim_surplus_and_same_sponsor_renewal() {
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let t0: u64 = 1_920_000_000_000;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(4u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 20_000 * FORT, fp).await.status.is_success());

    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &w,
        alice,
        "alice.p4",
        "https://alice.example/p4",
        [0u8; 32],
        pay.spend_pk,
        &pay.viewing_ek,
        csum,
    );
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    let dapp_contract = sha3_256(b"dao001-renewable-dapp");
    let genesis = [0u8; 32];
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = derive_fip103_sponsor_id(&sponsor_kp.pubkey).unwrap();
    let pop_dg = compute_fip103_sponsor_pop_digest(
        4314,
        &genesis,
        &sponsor_id,
        dao_addr.as_bytes(),
        100_000_000_000u128,
        100 * FORT,
        Some(Address(dapp_contract)),
    );
    let sponsor_pop_sig = sponsor_kp.sign(&pop_dg).unwrap();

    let submit_p4 = |amt: u128| {
        let mut pl = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
        pl.push(4u8);
        push_str(&mut pl, "Pool 4 Sponsored DApp Grant");
        push_str(&mut pl, "https://grants.fortitude.grexie.com/p4");
        pl.extend_from_slice(&sha3_256(b"p4-spec"));
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&0u16.to_le_bytes());
        pl.extend_from_slice(&0u64.to_le_bytes());
        pl.extend_from_slice(&(60 * DAY_MS).to_le_bytes());
        pl.push(1u8);
        pl.extend_from_slice(&dapp_contract);
        pl.extend_from_slice(&(100_000_000_000u128).to_le_bytes());
        pl.extend_from_slice(&(100 * FORT).to_le_bytes());
        pl
    };

    // 1. Cycle 1: award 5,000 FORT -> bridge to L1 under `sponsor_id`
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 4, t0 + 1_000, 0, submit_p4(5_000 * FORT)).await.status else { panic!() };
    let pid1 = decode_u64(&out);
    let mut aw1 = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw1.extend_from_slice(&pid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5, t0 + 2_000, 0, aw1).await.status.is_success());

    let mut br1 = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    br1.extend_from_slice(&dapp_contract);
    br1.extend_from_slice(&sponsor_id);
    push_bytes(&mut br1, &sponsor_kp.pubkey);
    push_bytes(&mut br1, &sponsor_pop_sig);
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 6, t0 + 3_000, 0, br1).await;
    assert!(r.status.is_success(), "initial bridgePool4ToL1 failed: {:?}", r.status);
    assert_eq!(r.sponsor_custody_funded, 5_000 * FORT);

    // 2. Simulate third-party L1 top-up on `sponsor_id` (+1,500 FORT) so `lr = 6,500 > rm = 5,000`
    let mut bud = provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
    bud.remaining_budget += 1_500 * FORT;
    let mut topup_batch = StateWriteBatch::default();
    topup_batch.sponsor_updates.insert(sponsor_id, bud);
    provider.commit_batch(topup_batch).unwrap();

    // 3. Expire & reclaim: `_p4Rec` must cleanly handle `lr > rm` surplus (+1,500 FORT) without underflow
    let t_exp = t0 + 61 * DAY_MS;
    let mut rec = fip4_selector("reclaimExpiredSponsorship(bytes32)").to_vec();
    rec.extend_from_slice(&dapp_contract);
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 7, t_exp, 0, rec).await;
    let VmStatus::Success(out) = r.status else { panic!("reclaim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 6_500 * FORT, "reclaim must return rm (5,000) + L1 surplus (1,500)");
    assert_eq!(r.sponsor_custody_reclaimed, 6_500 * FORT);
    assert_eq!(provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget, 0);

    let mut pa = fip4_selector("poolAvailable(u8)").to_vec();
    pa.push(4u8);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 8, t_exp, 0, pa.clone()).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 21_500 * FORT, "Pool 4 available balance must reflect rm + lr surplus");

    // 4. Cycle 2 (Renewal): award 3,000 FORT and bridge to the SAME `dapp_contract` & SAME `sponsor_id`!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 9, t_exp + 1_000, 0, submit_p4(3_000 * FORT)).await.status else { panic!() };
    let pid2 = decode_u64(&out);
    let mut aw2 = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw2.extend_from_slice(&pid2.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 10, t_exp + 2_000, 0, aw2).await.status.is_success());

    let mut br2 = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    br2.extend_from_slice(&dapp_contract);
    br2.extend_from_slice(&sponsor_id);
    push_bytes(&mut br2, &sponsor_kp.pubkey);
    push_bytes(&mut br2, &sponsor_pop_sig);
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t_exp + 3_000, 0, br2).await;
    assert!(r.status.is_success(), "DAO-001: renewal bridgePool4ToL1 on same sponsor_id failed: {:?}", r.status);
    assert_eq!(r.sponsor_custody_funded, 3_000 * FORT);
    assert_eq!(provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget, 3_000 * FORT);

    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 12, t_exp + 4_000, 0, pa).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 18_500 * FORT);
}

/// `DAO-005`:
/// - `voteRevokeGrant` with decaying third-party voters cannot push past the `2/3` supermajority threshold;
/// - `< 4%` cumulative milestone challengers succeed without resetting/halting milestone unlock;
/// - Post-rejection milestone escalation cleanly allows subsequent milestone re-review and claim.
#[tokio::test]
async fn fip116_dao005_decaying_vote_revoke_subthreshold_challengers_and_post_rejection_rereview() {
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let voters = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32], [0x55u8; 32]];
    let c1 = [0x66u8; 32];
    let c2 = [0x77u8; 32];
    let t0: u64 = 1_930_000_000_000;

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

    // 5 voters @ 100,000 each + 2 small challengers @ 8,000 each (3.10% combined < 4%, total = 516,000)
    for (i, v) in voters.iter().enumerate() {
        let mut sr = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        sr.extend_from_slice(&derive_tag40(*v, 4314, dao_addr));
        sr.extend_from_slice(&10_000u16.to_le_bytes());
        sr.extend_from_slice(&10u64.to_le_bytes());
        sr.extend_from_slice(&(if i < 2 { 10_000u16 } else { 0u16 }).to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3 + i as u64, t0, 0, sr).await.status.is_success());
    }
    for (i, c) in [c1, c2].iter().enumerate() {
        let mut sr = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        sr.extend_from_slice(&derive_tag40(*c, 4314, dao_addr));
        sr.extend_from_slice(&8_000u16.to_le_bytes());
        sr.extend_from_slice(&1u64.to_le_bytes());
        sr.extend_from_slice(&0u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 8 + i as u64, t0, 0, sr).await.status.is_success());
    }

    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &w,
        alice,
        "alice.dao5",
        "https://alice.example/dao5",
        [0u8; 32],
        pay.spend_pk,
        &pay.viewing_ek,
        csum,
    );
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 10, t0, 0, reg).await.status.is_success());

    // Submit & award 2-milestone grant (10,000 FORT total, 0 upfront, 0 cliff, 0 vest)
    let mut sub = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub.push(1u8);
    push_str(&mut sub, "Two-Milestone DAO-005 Grant");
    push_str(&mut sub, "https://grants.fortitude.grexie.com/dao5");
    sub.extend_from_slice(&sha3_256(b"dao5"));
    sub.extend_from_slice(&(10_000 * FORT).to_le_bytes());
    sub.extend_from_slice(&0u16.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.push(2u8);
    sub.extend_from_slice(&[0u8; 32]);
    sub.extend_from_slice(&0u128.to_le_bytes());
    sub.extend_from_slice(&0u128.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 1_000, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 12 + j as u64, t0 + 2_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 15, t0 + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 16, t0 + 7 * DAY_MS, 0, fin).await.status.is_success());

    // 1. Sub-threshold (< 4%) cumulative challengers (c1 + c2 = 16,000 / 516,000 = 3.10%) both succeed on tx
    //    without resetting the challenge window, and Milestone 1 still unlocks cleanly!
    let t_m1 = t0 + 8 * DAY_MS;
    let mut app_ms = fip4_selector("approveMilestone(u64)").to_vec();
    app_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 17, t_m1, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 18, t_m1, 0, app_ms.clone()).await.status.is_success());

    let mut ch_ms = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c1, 19, t_m1 + DAY_MS, 0, ch_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c2, 20, t_m1 + 2 * DAY_MS, 0, ch_ms.clone()).await.status.is_success());

    let clm1 = encode_claim_sealed(&w, pid, 5_000 * FORT);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 21, t_m1 + 7 * DAY_MS + 1_000, 0, clm1).await.status else {
        panic!("DAO-005: < 4% cumulative challengers must not block milestone 1 claim");
    };
    assert_eq!(decode_u128(&out), 5_000 * FORT);

    // 2. Decaying third-party voters (v2, v3, v4 at day 126 -> 60% power = 60,000 each -> 180,000 YES)
    //    vs fresher reviewers (v0, v1 last updated at day 8 -> 62/90 = 68.88% = 68,880 each -> 137,760 NO)
    //    meet 35% quorum (317,760 >= 180,600) but CANNOT push past > 2/3 (56.6% <= 66.67%) -> grant stays ST_AWARD!
    let t_dec = t0 + 126 * DAY_MS;
    let mut vrev = fip4_selector("voteRevokeGrant(u64,bool)").to_vec();
    vrev.extend_from_slice(&pid.to_le_bytes());
    vrev.push(0u8);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 22, t_dec, 0, vrev).await.status else { panic!() };
    let rev_id = decode_u64(&out);
    for (j, v) in [voters[2], voters[3], voters[4]].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&rev_id.to_le_bytes());
        vp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 23 + j as u64, t_dec + 1_000, 0, vp).await.status.is_success());
    }
    for (j, v) in [voters[0], voters[1]].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&rev_id.to_le_bytes());
        vp.push(2u8);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 26 + j as u64, t_dec + 2_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&rev_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 28, t_dec + 3 * DAY_MS, 0, qp).await.status.is_success());
    let mut fin_rev = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_rev.extend_from_slice(&rev_id.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 29, t_dec + 7 * DAY_MS, 0, fin_rev).await.status.is_success(), "revocation <= 2/3 must reject");

    // 3. Milestone 2: escalated challenge -> DAO vote REJECTS dispute -> post-rejection milestone re-review unlocks final 5,000 FORT!
    let t_m2 = t_dec + 8 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 30, t_m2, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 31, t_m2, 0, app_ms.clone()).await.status.is_success());
    // Reset #1 (voters[2] has >= 10% of pid's dn = 516,000)
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 32, t_m2 + DAY_MS, 0, ch_ms.clone()).await.status.is_success());
    // Re-approve
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 33, t_m2 + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 34, t_m2 + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    // Escalate #2 (voters[3])
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[3], 35, t_m2 + 3 * DAY_MS, 0, ch_ms).await.status.is_success());
    let VmStatus::Success(pc_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 35, t_m2 + 3 * DAY_MS, 0, fip4_selector("proposalCount()").to_vec()).await.status else { panic!() };
    let disp_id = decode_u64(&pc_out);

    // DAO votes NO on dispute -> queueProposal moves dispute to ST_REJ & increments `_msRnd[pid]`
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&disp_id.to_le_bytes());
        vp.push(2u8); // NO
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 36 + j as u64, t_m2 + 3 * DAY_MS + 1_000, 0, vp).await.status.is_success());
    }
    let mut qd = fip4_selector("queueProposal(u64)").to_vec();
    qd.extend_from_slice(&disp_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 39, t_m2 + 6 * DAY_MS, 0, qd).await.status.is_success());
    let mut fd = fip4_selector("finalizeAndAward(u64)").to_vec();
    fd.extend_from_slice(&disp_id.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 40, t_m2 + 10 * DAY_MS, 0, fd).await.status.is_success());

    // Post-rejection milestone re-review by the same reviewers succeeds & unlocks final 5,000 FORT!
    let t_rr = t_m2 + 7 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 41, t_rr, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 42, t_rr, 0, app_ms).await.status.is_success());
    let clm2 = encode_claim_sealed(&w, pid, 5_000 * FORT);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 43, t_rr + 7 * DAY_MS + 1_000, 0, clm2).await.status else {
        panic!("DAO-005: post-rejection milestone re-review claim failed");
    };
    assert_eq!(decode_u128(&out), 5_000 * FORT);
}

/// `DAO-007`: `claimGrantVested` MUST revert if `sealedEnvelope[0..32] == _pSpk[rec]` (static stealth address reuse).
#[tokio::test]
async fn fip116_dao007_claim_rejects_static_registered_stealth_pk() {
    let compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO.for");
    let vm = FortVm::with_v16_defaults().unwrap();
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
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let t0: u64 = 1_940_000_000_000;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 10_000 * FORT, fp).await.status.is_success());

    let pay = w.payment_address();
    let csum = forts2_checksum(&pay.spend_pk, &pay.viewing_ek);
    let reg = encode_register_participant(
        &compiled,
        dao_addr,
        4314,
        &w,
        alice,
        "alice.dao7",
        "https://alice.example/dao7",
        [0u8; 32],
        pay.spend_pk,
        &pay.viewing_ek,
        csum,
    );
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    let mut sub = fip4_selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub.push(1u8);
    push_str(&mut sub, "Upfront Privacy Check");
    push_str(&mut sub, "https://grants.fortitude.grexie.com/dao7");
    sub.extend_from_slice(&sha3_256(b"dao7"));
    sub.extend_from_slice(&(5_000 * FORT).to_le_bytes());
    sub.extend_from_slice(&2000u16.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.extend_from_slice(&0u64.to_le_bytes());
    sub.push(1u8);
    sub.extend_from_slice(&[0u8; 32]);
    sub.extend_from_slice(&0u128.to_le_bytes());
    sub.extend_from_slice(&0u128.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 4, t0 + 1_000, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    let mut aw = fip4_selector("authorityAwardGrant(u64)").to_vec();
    aw.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5, t0 + 2_000, 0, aw).await.status.is_success());

    // Mutate `sealedEnvelope[0..32]` to match `_pSpk[alice]` (`pay.spend_pk`) -> MUST revert!
    let mut bad_clm = encode_claim_sealed(&w, pid, 1_000 * FORT);
    // payload = selector[4] || pid[8] || amount[16] || len[2] || sealedEnvelope[1813]
    bad_clm[30..62].copy_from_slice(&pay.spend_pk);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 6, t0 + 3_000, 0, bad_clm).await.status.is_success(),
        "DAO-007: claimGrantVested MUST revert when sealedEnvelope[0..32] == _pSpk[rec]"
    );

    // Fresh one-time stealth_pk_hash succeeds cleanly!
    let good_clm = encode_claim_sealed(&w, pid, 1_000 * FORT);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 7, t0 + 4_000, 0, good_clm).await.status else {
        panic!("fresh one-time sealedEnvelope claim should succeed");
    };
    assert_eq!(decode_u128(&out), 1_000 * FORT);
}

/// `v0.9.4` (`FIP-116` §6 / `FIP-1967` §4): Full end-to-end verification of `DaoUpgradeProxy`,
/// bare-implementation locking (`PROXY-M01` / `FORLICA-009`), Tier 4 upgrade governance (`k == 5`:
/// `>= 50%` quorum, `> 75%` approval, `1h` Maranaia / `30d` Mainnet timelock, `> 1/3` veto,
/// `FIP1967_TIMELOCK_SLOT` publication, zero `authorityAwardGrant` bypass, state/custody preservation),
/// and irreversible `freezeImplementation()` (`k == 6`).
#[tokio::test]
async fn fip116_v094_dao_upgrade_proxy_and_tier4_governance_lifecycle() {
    const PROXY_SRC: &str = include_str!("../../../contracts/DaoUpgradeProxy.for");
    const PROXY_WASM: &[u8] = include_bytes!("../../../contracts/DaoUpgradeProxy.wasm");
    const PROXY_SOLID: &[u8] = include_bytes!("../../../contracts/DaoUpgradeProxy.solid");

    let proxy_compiled = compile_for(PROXY_SRC, Some("DaoUpgradeProxy"), StorageTarget::Slots)
        .expect("compile DaoUpgradeProxy.for");
    assert!(
        proxy_compiled.component_wasm.len() <= 8192,
        "DaoUpgradeProxy.wasm should stay <= 8 KiB, got {}B",
        proxy_compiled.component_wasm.len()
    );
    assert_eq!(
        sha3_256(&proxy_compiled.component_wasm),
        sha3_256(PROXY_WASM),
        "DaoUpgradeProxy.wasm must match DaoUpgradeProxy.for"
    );
    assert_eq!(
        sha3_256(&proxy_compiled.solid_bytes),
        sha3_256(PROXY_SOLID),
        "DaoUpgradeProxy.solid must match DaoUpgradeProxy.for"
    );

    let dao_v1_compiled = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO v1");
    assert!(
        dao_v1_compiled.component_wasm.len() <= 65_536,
        "FortitudeGrantsDAO exceeds 64 KiB cap: {}B",
        dao_v1_compiled.component_wasm.len()
    );

    // Build a V2 implementation with an extra `v2Marker() -> uint64` view to prove delegatecall cutover.
    let v2_src = DAO_SRC.replacen(
        "    function supportsInterface(bytes4 id) external pure returns (bool) {",
        "    function v2Marker() external pure returns (uint64) { return 904; }\n\n    function supportsInterface(bytes4 id) external pure returns (bool) {",
        1,
    );
    let dao_v2_compiled = compile_for(&v2_src, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
        .expect("compile FortitudeGrantsDAO v2");
    assert!(dao_v2_compiled.component_wasm.len() <= 65_536);

    let dummy_src = "contract NonProxiable { uint64 public x; }";
    let dummy_compiled = compile_for(dummy_src, Some("NonProxiable"), StorageTarget::Slots).unwrap();

    // Run full lifecycle for BOTH Maranaia (4314 -> 1h Tier 4 timelock) AND Mainnet (4134 -> 30d Tier 4 timelock)!
    for (chain_id, base_tl_ms, expected_tier4_tl_ms) in [
        (4314u64, 3 * DAY_MS, 3_600_000u64),
        (4134u64, 7 * DAY_MS, 30 * DAY_MS),
    ] {
        let vm = FortVm::with_v17_defaults().unwrap().with_chain_id(chain_id);
        let prep_proxy = vm.prepare_contract_onchain(&proxy_compiled.component_wasm).unwrap();
        let prep_v1 = vm.prepare_contract_onchain(&dao_v1_compiled.component_wasm).unwrap();
        let prep_v2 = vm.prepare_contract_onchain(&dao_v2_compiled.component_wasm).unwrap();
        let prep_dummy = vm.prepare_contract_onchain(&dummy_compiled.component_wasm).unwrap();

        let provider = Arc::new(MemoryStateProvider::new());
        let proxy_addr = fort_state::dao_treasury_address_for_chain(chain_id);
        let impl_v1_addr = fort_state::dao_implementation_address_for_chain(chain_id);
        let unlocked_impl_addr = Address(sha3_256(b"fort:test:unlocked-impl"));
        let impl_v2_addr = Address(sha3_256(b"fort:test:dao-impl-v2"));
        let dummy_addr = Address(sha3_256(b"fort:test:non-proxiable"));
        let bad_proxy_addr = Address(sha3_256(b"fort:test:bad-proxy"));

        let mut deploy_batch = StateWriteBatch::default();
        deploy_batch.code.insert(prep_proxy.code_hash, prep_proxy.component_bytes.clone());
        deploy_batch.code.insert(prep_v1.code_hash, prep_v1.component_bytes.clone());
        deploy_batch.code.insert(prep_v2.code_hash, prep_v2.component_bytes.clone());
        deploy_batch.code.insert(prep_dummy.code_hash, prep_dummy.component_bytes.clone());
        for (addr, ch) in [
            (proxy_addr, prep_proxy.code_hash),
            (bad_proxy_addr, prep_proxy.code_hash),
            (impl_v1_addr, prep_v1.code_hash),
            (unlocked_impl_addr, prep_v1.code_hash),
            (impl_v2_addr, prep_v2.code_hash),
            (dummy_addr, prep_dummy.code_hash),
        ] {
            deploy_batch.accounts.insert(addr, Account { balance: 0, code_hash: Some(ch), ..Default::default() });
        }
        provider.commit_batch(deploy_batch).unwrap();

        let grexie = [0xAAu8; 32];
        let attacker = [0xEEu8; 32];
        let genesis_hash = sha3_256(format!("v094-test-genesis-{chain_id}").as_bytes());
        let t0: u64 = 1_950_000_000_000;

        // 1. Unlocked bare impl MUST fail proxiableUUID() and fail DaoUpgradeProxy constructor!
        let uuid_sel = fip4_selector("proxiableUUID()").to_vec();
        assert!(
            !vm_call_with_value(&vm, &provider, unlocked_impl_addr, prep_v1.code_hash, &prep_v1.component_bytes, attacker, 1, t0, 0, uuid_sel.clone()).await.status.is_success(),
            "unlocked bare impl proxiableUUID() must revert"
        );
        let mut bad_ctor = fort_crypto::INIT_SELECTOR.to_vec();
        bad_ctor.extend_from_slice(unlocked_impl_addr.as_bytes());
        bad_ctor.extend_from_slice(&0u16.to_le_bytes());
        assert!(
            !vm_call_with_value(&vm, &provider, bad_proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 1, t0, 0, bad_ctor).await.status.is_success(),
            "DaoUpgradeProxy constructor must reject unlocked bare impl"
        );

        // 2. Lock bare impl_v1 & impl_v2 via constructor(0, 0, 0, 0, 0) (`PROXY-M01`)
        let mut lock_pl = fort_crypto::INIT_SELECTOR.to_vec();
        lock_pl.extend_from_slice(&[0u8; 28]);
        assert!(vm_call_with_value(&vm, &provider, impl_v1_addr, prep_v1.code_hash, &prep_v1.component_bytes, grexie, 1, t0, 0, lock_pl.clone()).await.status.is_success());
        assert!(vm_call_with_value(&vm, &provider, impl_v2_addr, prep_v2.code_hash, &prep_v2.component_bytes, grexie, 1, t0, 0, lock_pl.clone()).await.status.is_success());

        // Direct proxiableUUID() on locked impl_v1 returns exact FIP1967_IMPLEMENTATION_SLOT
        let VmStatus::Success(uuid_out) = vm_call_with_value(&vm, &provider, impl_v1_addr, prep_v1.code_hash, &prep_v1.component_bytes, attacker, 2, t0, 0, uuid_sel.clone()).await.status else {
            panic!("locked bare impl proxiableUUID() must succeed");
        };
        assert_eq!(uuid_out.as_slice(), &fort_crypto::FIP1967_IMPLEMENTATION_SLOT);

        // Hijacking locked bare impl_v1 via initWithGenesis MUST revert!
        let mut hijack_pl = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
        hijack_pl.extend_from_slice(&chain_id.to_le_bytes());
        hijack_pl.extend_from_slice(&genesis_hash);
        hijack_pl.extend_from_slice(&(7 * DAY_MS).to_le_bytes());
        hijack_pl.extend_from_slice(&base_tl_ms.to_le_bytes());
        hijack_pl.extend_from_slice(&1500u16.to_le_bytes());
        hijack_pl.extend_from_slice(&5500u16.to_le_bytes());
        assert!(
            !vm_call_with_value(&vm, &provider, impl_v1_addr, prep_v1.code_hash, &prep_v1.component_bytes, attacker, 2, t0, 0, hijack_pl.clone()).await.status.is_success(),
            "PROXY-M01: bare locked implementation initWithGenesis MUST revert"
        );

        // 3. Initialize DaoUpgradeProxy at proxy_addr (Stage 2 + Stage 3 genesis sequence)
        let mut inner_init = fip4_selector("initProxyCore(u64,u64,u64,u16,u16)").to_vec();
        inner_init.extend_from_slice(&chain_id.to_le_bytes());
        inner_init.extend_from_slice(&(7 * DAY_MS).to_le_bytes());
        inner_init.extend_from_slice(&base_tl_ms.to_le_bytes());
        inner_init.extend_from_slice(&1500u16.to_le_bytes());
        inner_init.extend_from_slice(&5500u16.to_le_bytes());

        let mut proxy_ctor = fort_crypto::INIT_SELECTOR.to_vec();
        proxy_ctor.extend_from_slice(impl_v1_addr.as_bytes());
        proxy_ctor.extend_from_slice(&(inner_init.len() as u16).to_le_bytes());
        proxy_ctor.extend_from_slice(&inner_init);
        let proxy_ctor_res = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 2, t0, 0, proxy_ctor.clone()).await;
        assert!(
            proxy_ctor_res.status.is_success(),
            "DaoUpgradeProxy constructor must succeed: {:?}",
            proxy_ctor_res.status
        );
        // Post-init call to proxy constructor (0x00000000) MUST revert!
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 3, t0, 0, proxy_ctor).await.status.is_success(),
            "DaoUpgradeProxy constructor re-init MUST revert"
        );
        // Bind genesisHash via fallback -> initWithGenesis
        assert!(
            vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 3, t0, 0, hijack_pl).await.status.is_success(),
            "proxy initWithGenesis binding must succeed"
        );

        // Delegated proxy.proxiableUUID() MUST revert (`FORLICA-009` notDelegated)
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 4, t0, 0, uuid_sel).await.status.is_success(),
            "FORLICA-009: delegated proxy.proxiableUUID() MUST revert"
        );

        // Verify FIP-1967 views and slots
        let VmStatus::Success(cur_impl) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 4, t0, 0, fip4_selector("implementation()").to_vec()).await.status else { panic!() };
        assert_eq!(cur_impl.as_slice(), impl_v1_addr.as_bytes());
        let VmStatus::Success(pend_impl) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 4, t0, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
        assert_eq!(pend_impl.as_slice(), &[0u8; 32]);
        let VmStatus::Success(frz) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 4, t0, 0, fip4_selector("isFrozen()").to_vec()).await.status else { panic!() };
        assert_eq!(frz, vec![0u8]);
        assert_eq!(
            provider.get_storage(&proxy_addr, &fort_crypto::FIP1967_ADMIN_SLOT).unwrap().as_deref(),
            Some(proxy_addr.as_bytes().as_slice()),
            "FIP1967_ADMIN_SLOT must be bound to dao_addr (self-governed)"
        );

        // 4. Fund Pool 1 through proxy and add 4 equal voters (total 5 voters = 50,000 power)
        let mut fp = fip4_selector("fundPool(u8)").to_vec();
        fp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 5, t0, 25_000 * FORT, fp).await.status.is_success());

        let voters: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
        for v in voters {
            let mut sr = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
            sr.extend_from_slice(&derive_tag40(v, chain_id, proxy_addr));
            sr.extend_from_slice(&10000u16.to_le_bytes());
            sr.extend_from_slice(&1u64.to_le_bytes());
            sr.extend_from_slice(&10000u16.to_le_bytes());
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 6, t0, 0, sr).await.status.is_success());
        }

        // 5. Reject non-proxiable, self, zero, and same-impl k==5 upgrade proposals
        for bad_target in [Address::ZERO, proxy_addr, impl_v1_addr, dummy_addr, unlocked_impl_addr] {
            let mut bp = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
            bp.push(5u8);
            bp.extend_from_slice(&derive_tag40(bad_target.0, chain_id, proxy_addr));
            bp.extend_from_slice(&0u16.to_le_bytes());
            bp.extend_from_slice(&0u64.to_le_bytes());
            bp.extend_from_slice(&0u16.to_le_bytes());
            assert!(
                !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 7, t0 + 1_000, 0, bp).await.status.is_success(),
                "k==5 must reject invalid target {}",
                bad_target.to_bech32m()
            );
        }

        // 6. Propose valid k==5 upgrade to impl_v2; verify authorityAwardGrant MUST revert!
        let mut p_upg = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p_upg.push(5u8);
        p_upg.extend_from_slice(&derive_tag40(impl_v2_addr.0, chain_id, proxy_addr));
        p_upg.extend_from_slice(&0u16.to_le_bytes());
        p_upg.extend_from_slice(&0u64.to_le_bytes());
        p_upg.extend_from_slice(&0u16.to_le_bytes());
        let VmStatus::Success(pid1_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 8, t0 + 2_000, 0, p_upg.clone()).await.status else {
            panic!("valid k==5 proposal must succeed");
        };
        let pid1 = decode_u64(&pid1_out);

        let mut aw = fip4_selector("authorityAwardGrant(u64)").to_vec();
        aw.extend_from_slice(&pid1.to_le_bytes());
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 9, t0 + 3_000, 0, aw).await.status.is_success(),
            "FIP-116 §6.2: grantAuthority MUST NOT bypass Tier 4 via authorityAwardGrant"
        );

        // 7. Vote 3 YES / 1 NO (75% exact — NOT > 75%!) -> MUST reject on queueProposal!
        for (idx, (v, ch)) in [(grexie, 1u8), (voters[0], 1u8), (voters[1], 1u8), (voters[2], 2u8)].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid1.to_le_bytes());
            cv.push(ch);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 10 + idx as u64, t0 + 10_000, 0, cv).await.status.is_success());
        }
        let t_q1 = t0 + 7 * DAY_MS + 10_000;
        let mut qp1 = fip4_selector("queueProposal(u64)").to_vec();
        qp1.extend_from_slice(&pid1.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 15, t_q1, 0, qp1).await.status.is_success());
        let VmStatus::Success(pend_after_rej) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 15, t_q1, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
        assert_eq!(pend_after_rej.as_slice(), &[0u8; 32], "75.00% approval (<= 75%) must reject");

        // 8. Re-propose k==5, pass with 4/5 YES (80% quorum, 100% approval), queue -> sets FIP1967_TIMELOCK_SLOT,
        //    verify early finalize reverts, then veto (> 1/3 = 2/5) clears FIP1967_TIMELOCK_SLOT!
        let VmStatus::Success(pid2_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 16, t_q1 + 1_000, 0, p_upg.clone()).await.status else { panic!() };
        let pid2 = decode_u64(&pid2_out);
        for (idx, v) in [grexie, voters[0], voters[1], voters[2]].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid2.to_le_bytes());
            cv.push(1u8);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 17 + idx as u64, t_q1 + 10_000, 0, cv).await.status.is_success());
        }
        let t_q2 = t_q1 + 7 * DAY_MS + 10_000;
        let mut qp2 = fip4_selector("queueProposal(u64)").to_vec();
        qp2.extend_from_slice(&pid2.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 22, t_q2, 0, qp2).await.status.is_success());
        let VmStatus::Success(pend_q2) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 22, t_q2, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
        assert_eq!(pend_q2.as_slice(), impl_v2_addr.as_bytes(), "queueProposal must publish impl_v2 in FIP1967_TIMELOCK_SLOT");

        // Concurrent k==5 proposal while one is queued MUST revert
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[1], 23, t_q2 + 1_000, 0, p_upg.clone()).await.status.is_success(),
            "concurrent k==5 proposal while upgrade is queued must revert"
        );
        // Finalize 1ms BEFORE Tier 4 timelock expiry MUST revert!
        let mut fin2 = fip4_selector("finalizeAndAward(u64)").to_vec();
        fin2.extend_from_slice(&pid2.to_le_bytes());
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 24, t_q2 + expected_tier4_tl_ms - 1, 0, fin2).await.status.is_success(),
            "Tier 4 upgrade must not execute before timelock expiry ({expected_tier4_tl_ms}ms on chain {chain_id})"
        );
        // Veto by 2 of 5 voters (40% > 1/3) cancels upgrade and clears FIP1967_TIMELOCK_SLOT!
        for (idx, v) in [voters[2], voters[3]].into_iter().enumerate() {
            let mut vt = fip4_selector("vetoProposal(u64)").to_vec();
            vt.extend_from_slice(&pid2.to_le_bytes());
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 25 + idx as u64, t_q2 + 60_000, 0, vt).await.status.is_success());
        }
        let VmStatus::Success(pend_after_veto) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 27, t_q2 + 61_000, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
        assert_eq!(pend_after_veto.as_slice(), &[0u8; 32], "vetoProposal must clear FIP1967_TIMELOCK_SLOT");

        // 9. Re-propose k==5, pass voting, queue, wait full Tier 4 timelock, and finalize upgrade to V2!
        let t_p3 = t_q2 + 120_000;
        let VmStatus::Success(pid3_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 28, t_p3, 0, p_upg.clone()).await.status else { panic!() };
        let pid3 = decode_u64(&pid3_out);
        for (idx, v) in [grexie, voters[0], voters[1], voters[2]].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid3.to_le_bytes());
            cv.push(1u8);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 29 + idx as u64, t_p3 + 10_000, 0, cv).await.status.is_success());
        }
        let t_q3 = t_p3 + 7 * DAY_MS + 10_000;
        let mut qp3 = fip4_selector("queueProposal(u64)").to_vec();
        qp3.extend_from_slice(&pid3.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 34, t_q3, 0, qp3).await.status.is_success());

        let t_exec = t_q3 + expected_tier4_tl_ms;
        let mut fin3 = fip4_selector("finalizeAndAward(u64)").to_vec();
        fin3.extend_from_slice(&pid3.to_le_bytes());
        assert!(
            vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 35, t_exec, 0, fin3).await.status.is_success(),
            "Tier 4 upgrade must finalize cleanly at exact timelock expiry on chain {chain_id}"
        );

        // Verify cutover to V2 + 100% state & custody preservation!
        let VmStatus::Success(impl_now) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 36, t_exec, 0, fip4_selector("implementation()").to_vec()).await.status else { panic!() };
        assert_eq!(impl_now.as_slice(), impl_v2_addr.as_bytes());
        let VmStatus::Success(v2_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 36, t_exec, 0, fip4_selector("v2Marker()").to_vec()).await.status else {
            panic!("proxy must now delegate to V2 implementation");
        };
        assert_eq!(decode_u64(&v2_out), 904);
        let mut pa_pl = fip4_selector("poolAvailable(u8)").to_vec();
        pa_pl.push(1u8);
        let VmStatus::Success(pa_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 36, t_exec, 0, pa_pl).await.status else { panic!() };
        assert_eq!(decode_u128(&pa_out), 25_000 * FORT, "poolAvailable[1] must be preserved across upgrade");
        assert_eq!(
            provider.get_custody_state(&proxy_addr).unwrap().unwrap().custody_balance,
            25_000 * FORT,
            "FIP-115 custody balance must remain on proxy_addr across upgrade"
        );

        // 10. Tier 4 irreversible freeze (`k == 6`): permanently sets FIP1967_FROZEN_SLOT and blocks future upgrades!
        let mut p_frz = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p_frz.push(6u8);
        p_frz.extend_from_slice(&derive_tag40(impl_v2_addr.0, chain_id, proxy_addr));
        p_frz.extend_from_slice(&0u16.to_le_bytes());
        p_frz.extend_from_slice(&0u64.to_le_bytes());
        p_frz.extend_from_slice(&0u16.to_le_bytes());
        let VmStatus::Success(pid4_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 37, t_exec + 1_000, 0, p_frz.clone()).await.status else { panic!() };
        let pid4 = decode_u64(&pid4_out);
        for (idx, v) in [grexie, voters[0], voters[1], voters[2]].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid4.to_le_bytes());
            cv.push(1u8);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 38 + idx as u64, t_exec + 10_000, 0, cv).await.status.is_success());
        }
        let t_q4 = t_exec + 7 * DAY_MS + 10_000;
        let mut qp4 = fip4_selector("queueProposal(u64)").to_vec();
        qp4.extend_from_slice(&pid4.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 43, t_q4, 0, qp4).await.status.is_success());
        let mut fin4 = fip4_selector("finalizeAndAward(u64)").to_vec();
        fin4.extend_from_slice(&pid4.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 44, t_q4 + expected_tier4_tl_ms, 0, fin4).await.status.is_success());

        let VmStatus::Success(frz_after) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 45, t_q4 + expected_tier4_tl_ms, 0, fip4_selector("isFrozen()").to_vec()).await.status else { panic!() };
        assert_eq!(frz_after, vec![1u8], "isFrozen() must be true after k==6 freeze");

        // Any future k==5 upgrade back to impl_v1 MUST revert permanently!
        let mut p_back = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p_back.push(5u8);
        p_back.extend_from_slice(&derive_tag40(impl_v1_addr.0, chain_id, proxy_addr));
        p_back.extend_from_slice(&0u16.to_le_bytes());
        p_back.extend_from_slice(&0u64.to_le_bytes());
        p_back.extend_from_slice(&0u16.to_le_bytes());
        assert!(
            !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 46, t_q4 + expected_tier4_tl_ms + 1_000, 0, p_back).await.status.is_success(),
            "frozen proxy must permanently reject k==5 upgrades"
        );
    }
}
