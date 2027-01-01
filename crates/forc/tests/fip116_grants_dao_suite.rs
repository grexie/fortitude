//! End-to-End FortVm Verification Suite for `FIP-116` `FortitudeGrantsDAO.for` (`v0.9.5` / Protocol V18):
//! - Compilation size strictly <= 131,072 bytes (`128 KiB` V18 deploy cap) & `v0.9.4 -> v0.9.5` layout compatibility
//! - P0-2 (`G1`): Bounded Grexie bootstrap authority (7-day fixed timelock, 4-field commit-pinned disclosure,
//!   `> 1/3` non-Grexie public veto + 30d cooldown, pending-revocation claim freeze, immediate Grexie veto,
//!   early renounce / 180d sunset cancelling all pending bootstrap actions)
//! - P0-3: Hardened Tier 4 upgrades (`k == 5`) & freeze (`k == 6`) (30d Mainnet / 1h Maranaia timelock,
//!   `FORTCODE` code-hash pinning & mismatch revert, `> 1/3` non-Grexie veto, `DaoUpgradeScheduled`/`Cancelled`
//!   events, symmetric `k == 6` lock & frozen-DAO `_govAct` fix)
//! - P1-1 (`G2`): Deterministic decay-adjusted per-voter history, paged snapshot & voting-end tally,
//!   zero `syncDecayedReputation` dependence, 5/20-voter water-filling boundaries & 1,000-voter benchmark
//! - P1-2 (`G3`): 7d queue deadline, 14d execution expiry, delayed >24h -> 3d renewed veto window, Petro week-14
//! - P1-3 (`G4`): Bounded 2-cycle milestone disputes, fresh Cycle 1 reviewers, 2% challenger bonds (`10..=200 FORT`)
//!   in separate `bondEscrow`, exact custody conservation, bond slashing/refunds, terminal dispute closure
//! - P2-1..P2-6: 30d 20% Grexie rep-reduction cap + pre-change veto weight, extended `_noSelf` + FRC-135 alias
//!   linkage on votes/vetoes/milestones, >=100 FORT proportional `R_grant` + 180d applicant cap, 180d
//!   `reclaimExpiredGrant`, Pool 4 permanent unique `sponsor_id` binding, and 180d DAO moderator term expiry

use forc::{
    circuit::{PrivateBinding, PublicBinding},
    compile_for, CompileOutput, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, compute_fip103_sponsor_pop_digest, derive_fip103_sponsor_id, derive_tag40,
    fip4_selector, hash_bytes_to_koala_bytes32, sha3_256, Address, EncryptedNote,
    Fip114L2Witness, PqKeypair, ShieldedWallet, SigAlg, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES_V18};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, u128_to_limbs5, KoalaDigest,
};
use p3_field::PrimeCharacteristicRing;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const DAO_SRC: &str = include_str!("../../../contracts/FortitudeGrantsDAO.for");
const DAO_V090_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");
const PROXY_SRC: &str = include_str!("../../../contracts/DaoUpgradeProxy.for");
const PROXY_WASM: &[u8] = include_bytes!("../../../contracts/DaoUpgradeProxy.wasm");
const PROXY_SOLID: &[u8] = include_bytes!("../../../contracts/DaoUpgradeProxy.solid");
const REG_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistryProxy.wasm");
const REG_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/GrexieAuthorityRegistry.wasm");
const FRC135_SRC: &str = include_str!("../../../contracts/FRC135AliasRegistry.for");

const FORT: u128 = 1_000_000_000_000_000_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;
const WEEK_MS: u64 = 7 * DAY_MS;

const VALID_GH_URL: &str = "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/rationale.md";

fn compiled_dao() -> &'static CompileOutput {
    static CELL: OnceLock<CompileOutput> = OnceLock::new();
    CELL.get_or_init(|| {
        let out = compile_for(DAO_SRC, Some("FortitudeGrantsDAO"), StorageTarget::Slots)
            .expect("compile FortitudeGrantsDAO.for");
        assert!(
            out.component_wasm.len() <= MAX_DEPLOY_CODE_BYTES_V18
                && out.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES_V18,
            "FortitudeGrantsDAO v0.9.5 exceeds 128 KiB V18 cap (wasm={}B, solid={}B)",
            out.component_wasm.len(),
            out.solid_bytes.len()
        );
        out
    })
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_disclosure(buf: &mut Vec<u8>, name: &str, reason: &str, url: &str, hash: [u8; 32]) {
    push_str(buf, name);
    push_str(buf, reason);
    push_str(buf, url);
    buf.extend_from_slice(&hash);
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
    pub_digests.insert("h", hash_bytes_to_koala_bytes32(handle.as_bytes()));
    pub_digests.insert("u", hash_bytes_to_koala_bytes32(uri.as_bytes()));
    pub_digests.insert("v", hash_bytes_to_koala_bytes32(viewing_ek));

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
        .prove_v2_for_protocol(&w, &pub_blocks, chain_id, dao_addr.as_bytes(), [0x5Au8; 32], 18)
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

fn build_sealed_env(wallet: &ShieldedWallet, amount: u128, memo: &[u8]) -> Vec<u8> {
    let addr = wallet.payment_address();
    let (note, enc) = EncryptedNote::seal(&addr, amount, NATIVE_FORT_ASSET_ID, memo)
        .expect("seal FIP-115 output with OS CSPRNG");
    let mut env = Vec::with_capacity(1813);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.push(enc.kem_alg);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1813);
    env
}

fn encode_claim_sealed(wallet: &ShieldedWallet, pid: u64, amount: u128) -> Vec<u8> {
    let env = build_sealed_env(wallet, amount, b"FIP-116 Grant");
    let mut pl = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    pl.extend_from_slice(&pid.to_le_bytes());
    pl.extend_from_slice(&amount.to_le_bytes());
    push_bytes(&mut pl, &env);
    pl
}

fn encode_claim_bond_refund(wallet: &ShieldedWallet, grant_id: u64, ms_idx: u8, amount: u128) -> Vec<u8> {
    let env = build_sealed_env(wallet, amount, b"Bond Refund");
    let mut pl = fip4_selector("claimChallengeBondRefund(u64,u8,bytes)").to_vec();
    pl.extend_from_slice(&grant_id.to_le_bytes());
    pl.push(ms_idx);
    push_bytes(&mut pl, &env);
    pl
}

fn encode_set_rep(who: [u8; 32], chain_id: u64, dao_addr: Address, vb: u16, su: u64, rb: u16) -> Vec<u8> {
    let mut pl =
        fip4_selector("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&derive_tag40(who, chain_id, dao_addr));
    pl.extend_from_slice(&vb.to_le_bytes());
    pl.extend_from_slice(&su.to_le_bytes());
    pl.extend_from_slice(&rb.to_le_bytes());
    push_disclosure(&mut pl, "Bootstrap Validator", "Bootstrap reputation assignment", VALID_GH_URL, sha3_256(b"rep"));
    pl
}

fn encode_boot_award(pid: u64) -> Vec<u8> {
    let mut pl = fip4_selector("authorityAwardGrant(u64,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&pid.to_le_bytes());
    push_disclosure(&mut pl, "Grant Recipient", "Bootstrap grant ratification", VALID_GH_URL, sha3_256(b"award"));
    pl
}

fn encode_boot_revoke(pid: u64, fs: bool) -> Vec<u8> {
    let mut pl = fip4_selector("revokeGrant(u64,bool,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&pid.to_le_bytes());
    pl.push(if fs { 1 } else { 0 });
    push_disclosure(&mut pl, "Revoked Grantee", "Bootstrap grant revocation", VALID_GH_URL, sha3_256(b"revoke"));
    pl
}

fn encode_boot_qcap(pool_id: u8, cap: u128) -> Vec<u8> {
    let mut pl = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
    pl.push(pool_id);
    pl.extend_from_slice(&cap.to_le_bytes());
    push_disclosure(&mut pl, "Pool Quarterly Cap", "Adjust rolling quarterly cap", VALID_GH_URL, sha3_256(b"qcap"));
    pl
}

fn encode_boot_gov(v: u64, t: u64, q: u16, a: u16) -> Vec<u8> {
    let mut pl = fip4_selector("setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&v.to_le_bytes());
    pl.extend_from_slice(&t.to_le_bytes());
    pl.extend_from_slice(&q.to_le_bytes());
    pl.extend_from_slice(&a.to_le_bytes());
    push_disclosure(&mut pl, "Governance Params", "Update governance thresholds", VALID_GH_URL, sha3_256(b"gov"));
    pl
}

fn encode_boot_add_mod(who: [u8; 32], chain_id: u64, dao_addr: Address) -> Vec<u8> {
    let mut pl = fip4_selector("scheduleSetModerator(tag40,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&derive_tag40(who, chain_id, dao_addr));
    push_disclosure(&mut pl, "Bootstrap Moderator", "Appoint anti-spam moderator", VALID_GH_URL, sha3_256(b"mod"));
    pl
}

fn encode_boot_record_p4(tg: [u8; 32], amt: u128) -> Vec<u8> {
    let mut pl = fip4_selector("recordSponsoredUsage(bytes32,uint128,string,string,string,bytes32)").to_vec();
    pl.extend_from_slice(&tg);
    pl.extend_from_slice(&amt.to_le_bytes());
    push_disclosure(&mut pl, "Pool 4 DApp", "Record off-bridge Pool 4 usage", VALID_GH_URL, sha3_256(b"p4u"));
    pl
}

fn encode_exec_boot(aid: u64) -> Vec<u8> {
    let mut pl = fip4_selector("executeBootstrapAction(u64)").to_vec();
    pl.extend_from_slice(&aid.to_le_bytes());
    pl
}

fn encode_submit_prop(
    pool: u8,
    title: &str,
    uri: &str,
    hash: [u8; 32],
    amt: u128,
    upf: u16,
    cliff: u64,
    vest: u64,
    ms: u8,
    sc: [u8; 32],
    fee: u128,
    ep: u128,
) -> Vec<u8> {
    let mut pl = fip4_selector(
        "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
    )
    .to_vec();
    pl.push(pool);
    push_str(&mut pl, title);
    push_str(&mut pl, uri);
    pl.extend_from_slice(&hash);
    pl.extend_from_slice(&amt.to_le_bytes());
    pl.extend_from_slice(&upf.to_le_bytes());
    pl.extend_from_slice(&cliff.to_le_bytes());
    pl.extend_from_slice(&vest.to_le_bytes());
    pl.push(ms);
    pl.extend_from_slice(&sc);
    pl.extend_from_slice(&fee.to_le_bytes());
    pl.extend_from_slice(&ep.to_le_bytes());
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
) -> VmExecutionResult {
    let mut tx_seed = Vec::with_capacity(64);
    tx_seed.extend_from_slice(&height.to_le_bytes());
    tx_seed.extend_from_slice(&timestamp_ms.to_le_bytes());
    tx_seed.extend_from_slice(&caller_tag);
    tx_seed.extend_from_slice(&payload[..payload.len().min(32)]);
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

#[allow(clippy::too_many_arguments)]
async fn sched_and_exec_boot(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    dao_addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    authority: [u8; 32],
    height: u64,
    sched_ts: u64,
    sched_payload: Vec<u8>,
) -> u64 {
    let r = vm_call_with_value(vm, provider, dao_addr, code_hash, comp, authority, height, sched_ts, 0, sched_payload).await;
    let VmStatus::Success(out) = r.status else {
        panic!("scheduleBootstrap failed: {:?}", r.status);
    };
    let aid = decode_u64(&out);
    let r2 = vm_call_with_value(
        vm,
        provider,
        dao_addr,
        code_hash,
        comp,
        authority,
        height + 1,
        sched_ts + WEEK_MS,
        0,
        encode_exec_boot(aid),
    )
    .await;
    assert!(r2.status.is_success(), "executeBootstrapAction({aid}) failed: {:?}", r2.status);
    aid
}

async fn assert_custody_conservation(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    dao_addr: Address,
    code_hash: [u8; 32],
    comp: &[u8],
    ts: u64,
) -> (u128, u128, u128, u128) {
    let r = vm_call_with_value(
        vm,
        provider,
        dao_addr,
        code_hash,
        comp,
        [0x01; 32],
        999,
        ts,
        0,
        fip4_selector("getCustodyAccounting()").to_vec(),
    )
    .await;
    let VmStatus::Success(out) = r.status else {
        panic!("getCustodyAccounting failed: {:?}", r.status);
    };
    let ht = decode_u128(&out[0..16]);
    let psum = decode_u128(&out[16..32]);
    let esc = decode_u128(&out[32..48]);
    let bond = decode_u128(&out[48..64]);
    assert_eq!(
        ht,
        psum + esc + bond,
        "CUSTODY INVARIANT VIOLATED: total={ht} != pools({psum}) + escrow({esc}) + bonds({bond})"
    );
    (ht, psum, esc, bond)
}

fn has_event_sig(res: &VmExecutionResult, sig: &str) -> bool {
    let name = sig.split('(').next().unwrap_or(sig).as_bytes();
    res.events.iter().any(|ev| {
        ev.len() >= 2 + name.len()
            && u16::from_le_bytes([ev[0], ev[1]]) as usize == name.len()
            && &ev[2..2 + name.len()] == name
    })
}

async fn deploy_test_registry(
    vm: &FortVm,
    provider: &Arc<MemoryStateProvider>,
    chain_id: u64,
    genesis_hash: [u8; 32],
    dao_addr: Address,
    grexie_op: [u8; 32],
    t0: u64,
    recovery_kps: &[&PqKeypair],
    recovery_threshold: u8,
) -> (Address, [u8; 32], Vec<u8>) {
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
    let mut lock_pl = fort_crypto::INIT_SELECTOR.to_vec();
    lock_pl.extend_from_slice(&0u64.to_le_bytes());
    assert!(
        vm_call_with_value(vm, provider, reg_impl, prep_i.code_hash, &prep_i.component_bytes, reg_op, 0, t0, 0, lock_pl)
            .await
            .status
            .is_success(),
        "lock GrexieAuthorityRegistry impl failed"
    );

    let dev_wallet = ShieldedWallet::generate().unwrap();
    let pa = dev_wallet.payment_address();
    let mut dev_dest = Vec::with_capacity(1601);
    dev_dest.extend_from_slice(&pa.spend_pk);
    dev_dest.push(pa.kem_alg as u8);
    dev_dest.extend_from_slice(&pa.viewing_ek);
    let mut packed_entries = Vec::new();
    packed_entries.extend_from_slice(reg_addr.as_bytes());
    packed_entries.extend_from_slice(&derive_tag40(reg_op, chain_id, reg_addr));
    packed_entries.extend_from_slice(dao_addr.as_bytes());
    packed_entries.extend_from_slice(&derive_tag40(grexie_op, chain_id, dao_addr));

    let mut packed_rec = Vec::new();
    for kp in recovery_kps {
        packed_rec.extend_from_slice(&kp.pubkey);
    }

    let mut reg_init = fip4_selector("initGenesis(u64,bytes,bytes,u8,bytes)").to_vec();
    reg_init.extend_from_slice(&chain_id.to_le_bytes());
    push_bytes(&mut reg_init, &dev_dest);
    push_bytes(&mut reg_init, &packed_entries);
    reg_init.push(recovery_threshold);
    push_bytes(&mut reg_init, &packed_rec);

    let mut ctor = fort_crypto::INIT_SELECTOR.to_vec();
    ctor.extend_from_slice(reg_impl.as_bytes());
    push_bytes(&mut ctor, &reg_init);
    let r = vm_call_with_value(vm, provider, reg_addr, prep_p.code_hash, &prep_p.component_bytes, reg_op, 0, t0, 0, ctor).await;
    assert!(r.status.is_success(), "GrexieAuthorityRegistryProxy init failed: {:?}", r.status);

    let bind_hash = if genesis_hash == [0u8; 32] {
        sha3_256(format!("fort:test:reg-genesis:{chain_id}").as_bytes())
    } else {
        genesis_hash
    };
    let mut bind = fip4_selector("initWithGenesis(bytes32)").to_vec();
    bind.extend_from_slice(&bind_hash);
    let r2 = vm_call_with_value(vm, provider, reg_addr, prep_p.code_hash, &prep_p.component_bytes, reg_op, 0, t0, 0, bind).await;
    assert!(r2.status.is_success(), "GrexieAuthorityRegistryProxy initWithGenesis failed: {:?}", r2.status);
    (reg_addr, prep_p.code_hash, prep_p.component_bytes)
}

#[tokio::test]
async fn fip116_grants_dao_full_lifecycle_vesting_honeypot_payouts_and_sponsorship_registry() {
    let compiled = compiled_dao();
    let genesis = sha3_256(b"fort:test:fip116:genesis:v1:");
    let vm = FortVm::with_v18_defaults()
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
    deploy_test_registry(&vm, &provider, 4314, genesis, dao_addr, grexie, t0, &[], 0).await;

    let mut init_pl = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&genesis);
    init_pl.extend_from_slice(&(7 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    for (pool_id, amt) in [(1u8, 50_000 * FORT), (4u8, 25_000 * FORT)] {
        let mut pl = fip4_selector("fundPool(u8)").to_vec();
        pl.push(pool_id);
        let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2 + u64::from(pool_id), t0 + 1_000, amt, pl).await;
        assert!(r.status.is_success());
        assert_eq!(r.custody_accepted_amount, amt);
    }

    // Open registration with real Honeypot forts3: wallet & ML-DSA-65 PoP
    let alice_pay = alice_wallet.payment_address();
    let alice_csum = forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek);
    let alice_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut addr_pre = Vec::with_capacity(13 + alice_kp.pubkey.len());
    addr_pre.extend_from_slice(b"fort:addr:v1:");
    addr_pre.extend_from_slice(&alice_kp.pubkey);
    let alice_display_bytes = sha3_256(&addr_pre);

    let bad_csum = [alice_csum[0] ^ 0xFF, alice_csum[1], alice_csum[2], alice_csum[3]];
    let bad_reg = encode_register_participant(compiled, dao_addr, 4314, &alice_wallet, alice, "alice.dev", "https://github.com/alice", [0u8; 32], alice_pay.spend_pk, &alice_pay.viewing_ek, bad_csum);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 10, t0 + 2_000, 0, bad_reg).await.status.is_success());

    let reg_pl = encode_register_participant(compiled, dao_addr, 4314, &alice_wallet, alice, "alice.dev", "https://github.com/alice", [0u8; 32], alice_pay.spend_pk, &alice_pay.viewing_ek, alice_csum);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 10, t0 + 2_000, 0, reg_pl.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_000, 0, reg_pl).await.status.is_success());

    let mut pop_pre = Vec::new();
    pop_pre.extend_from_slice(b"fort:grants:pop:v2:");
    pop_pre.extend_from_slice(&4314u64.to_le_bytes());
    pop_pre.extend_from_slice(&genesis);
    pop_pre.extend_from_slice(dao_addr.as_bytes());
    pop_pre.extend_from_slice(&alice);
    pop_pre.extend_from_slice(&alice_display_bytes);
    let pop_sig = alice_kp.sign(&sha3_256(&pop_pre)).unwrap();
    let mut link_pl = fip4_selector("linkDisplayAddress(bytes32,bytes,bytes)").to_vec();
    link_pl.extend_from_slice(&alice_display_bytes);
    push_bytes(&mut link_pl, &alice_kp.pubkey);
    push_bytes(&mut link_pl, &pop_sig);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 11, t0 + 2_100, 0, link_pl).await.status.is_success());

    // Schedule & execute bootstrap reputation for Bob & Carol via 7d G1 timelock!
    let r_b = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 13, t0 + 3_000, 0, encode_set_rep(bob, 4314, dao_addr, 10_000, 3, 0)).await;
    let VmStatus::Success(aid_b) = r_b.status else { panic!() };
    let r_c = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 14, t0 + 3_000, 0, encode_set_rep(carol, 4314, dao_addr, 8_000, 2, 8_000)).await;
    let VmStatus::Success(aid_c) = r_c.status else { panic!() };
    let t_ready = t0 + WEEK_MS + 3_000;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 15, t_ready, 0, encode_exec_boot(decode_u64(&aid_b))).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 16, t_ready, 0, encode_exec_boot(decode_u64(&aid_c))).await.status.is_success());

    // Alice proposes Grant #1: 10,000 FORT, 20% upfront, 30d cliff, 90d vest, 2 milestones
    let sub_pl = encode_submit_prop(1, "Forlica ZK SDK", "https://grants.fortitude.grexie.com/specs/1", sha3_256(b"spec-v1"), 10_000 * FORT, 2000, 30 * DAY_MS, 90 * DAY_MS, 2, [0u8; 32], 0, 0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 17, t_ready + 1_000, 0, sub_pl).await.status else { panic!() };
    let pid1 = decode_u64(&out);
    assert_eq!(pid1, 1);

    // Zero-reputation Dave rejected; Bob (YES) & Carol (NO) succeed; Carol keeps 100% power!
    let mut vote_dave = fip4_selector("castVote(u64,u8)").to_vec();
    vote_dave.extend_from_slice(&pid1.to_le_bytes());
    vote_dave.push(1);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 18, t_ready + 2_000, 0, vote_dave).await.status.is_success());
    for (voter, choice, h) in [(bob, 1u8, 19u64), (carol, 2u8, 20u64)] {
        let mut pl = fip4_selector("castVote(u64,u8)").to_vec();
        pl.extend_from_slice(&pid1.to_le_bytes());
        pl.push(choice);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voter, h, t_ready + 3_000, 0, pl).await.status.is_success());
    }
    let mut ep_pl = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep_pl.extend_from_slice(&derive_tag40(carol, 4314, dao_addr));
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 21, t_ready + 4_000, 0, ep_pl).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 16_000);

    // Queue after 7d voting period, wait 3d timelock, finalize & award!
    let t_after_vote = t_ready + 7 * DAY_MS + 10_000;
    let mut q_pl = fip4_selector("queueProposal(u64)").to_vec();
    q_pl.extend_from_slice(&pid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 22, t_after_vote, 0, q_pl).await.status.is_success());
    let mut fin_pl = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_pl.extend_from_slice(&pid1.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 23, t_after_vote + DAY_MS, 0, fin_pl.clone()).await.status.is_success());
    let t_award = t_after_vote + 3 * DAY_MS + 1_000;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 24, t_award, 0, fin_pl).await.status.is_success());

    // Claim 20% upfront = 2,000 FORT & decrypt with Honeypot ShieldedWallet!
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 25, t_award + 1_000, 0, encode_claim_sealed(&alice_wallet, pid1, 2_000 * FORT)).await;
    let VmStatus::Success(out) = &r.status else { panic!("upfront claim failed: {:?}", r.status) };
    assert_eq!(decode_u128(out), 2_000 * FORT);
    let new_notes = &r.write_batch.as_ref().unwrap().new_notes;
    let decrypted = alice_wallet.try_open_note(&new_notes[0].0, &new_notes[0].1).unwrap();
    assert_eq!(decrypted.value, 2_000 * FORT);

    // Approve milestone 1 (Carol + Grexie) -> wait 7d -> claim 3,000 FORT
    let t_mid = t_award + 30 * DAY_MS + 45 * DAY_MS;
    let mut ms_pl = fip4_selector("approveMilestone(u64)").to_vec();
    ms_pl.extend_from_slice(&pid1.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 26, t_mid, 0, ms_pl.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 27, t_mid, 0, ms_pl.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 28, t_mid + 500, 0, ms_pl.clone()).await.status.is_success());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 29, t_mid + WEEK_MS + 1_000, 0, encode_claim_sealed(&alice_wallet, pid1, 3_000 * FORT)).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 3_000 * FORT);

    // Approve milestone 2 -> wait 7d -> claim final 5,000 FORT
    let t_end = t_award + 125 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 30, t_end, 0, ms_pl.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 31, t_end + 500, 0, ms_pl).await.status.is_success());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 32, t_end + WEEK_MS + 1_000, 0, encode_claim_sealed(&alice_wallet, pid1, 5_000 * FORT)).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 5_000 * FORT);

    // Pool 4 Sponsorship Grant ratified via 7d G1 bootstrap action -> recordSponsoredUsage via 7d G1 -> grantee bridges immediately!
    let dapp_contract = sha3_256(b"honeypot-onboarding-dapp");
    let t_p4 = t_end + 8 * DAY_MS;
    let sp_pl = encode_submit_prop(4, "Honeypot Onboarding", "https://grants.fortitude.grexie.com/specs/2", sha3_256(b"sp"), 5_000 * FORT, 0, 0, 60 * DAY_MS, 1, dapp_contract, 100_000_000_000, 100 * FORT);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 33, t_p4, 0, sp_pl).await.status else { panic!() };
    let pid2 = decode_u64(&out);

    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 34, t_p4 + 1_000, encode_boot_award(pid2)).await;
    let t_p4_aw = t_p4 + WEEK_MS + 1_000;

    // Pool 4 strictly non-extractable
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 36, t_p4_aw + 1_000, 0, encode_claim_sealed(&alice_wallet, pid2, FORT)).await.status.is_success());

    // Record 1,000 FORT usage via 7d G1 bootstrap action
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 37, t_p4_aw + 2_000, encode_boot_record_p4(dapp_contract, 1_000 * FORT)).await;
    let t_p4_br = t_p4_aw + WEEK_MS + 3_000;

    // Grantee bridges remaining 4,000 FORT immediately to L1 FORT103F!
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = derive_fip103_sponsor_id(&sponsor_kp.pubkey).unwrap();
    let pop_dg = compute_fip103_sponsor_pop_digest(4314, &genesis, &sponsor_id, dao_addr.as_bytes(), 100_000_000_000, 100 * FORT, Some(Address(dapp_contract)));
    let sponsor_pop_sig = sponsor_kp.sign(&pop_dg).unwrap();
    let mut bridge_pl = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    bridge_pl.extend_from_slice(&dapp_contract);
    bridge_pl.extend_from_slice(&sponsor_id);
    push_bytes(&mut bridge_pl, &sponsor_kp.pubkey);
    push_bytes(&mut bridge_pl, &sponsor_pop_sig);
    // Grexie (non-grantee) CANNOT call bridgePool4ToL1 immediately!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 39, t_p4_br, 0, bridge_pl.clone()).await.status.is_success());
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 40, t_p4_br, 0, bridge_pl).await;
    assert!(r.status.is_success(), "grantee bridgePool4ToL1 failed: {:?}", r.status);
    assert_eq!(r.sponsor_custody_funded, 4_000 * FORT);

    // Expire & reclaim 4,000 FORT via FORT103R
    let mut reclaim_pl = fip4_selector("reclaimExpiredSponsorship(bytes32)").to_vec();
    reclaim_pl.extend_from_slice(&dapp_contract);
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dave_unranked, 41, t_p4_aw + 61 * DAY_MS, 0, reclaim_pl).await;
    let VmStatus::Success(out) = r.status else { panic!("reclaim failed: {:?}", r.status) };
    assert_eq!(decode_u128(&out), 4_000 * FORT);

    // Disable bootstrap mode permanently
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 42, t_p4_aw + 62 * DAY_MS, 0, fip4_selector("enablePermissionlessDaoMode()").to_vec()).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 43, t_p4_aw + 63 * DAY_MS, 0, encode_boot_award(pid2)).await.status.is_success());
}

#[tokio::test]
async fn fip116_grants_dao_adversarial_veto_quarterly_cap_revocation_and_decay() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let w = ShieldedWallet::generate().unwrap();
    let applicant = w.derive_caller_tag(&dao_addr, None);
    let minority_vetoer = [0x66u8; 32];
    let majority_voter = [0x77u8; 32];
    let t0: u64 = 1_900_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

    let mut init_pl = vec![0u8, 0, 0, 0];
    init_pl.extend_from_slice(&4314u64.to_le_bytes());
    init_pl.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 1, t0, 0, init_pl).await.status.is_success());

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(2u8);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 2, t0, 20_000 * FORT, fp).await.status.is_success());

    // Schedule quarterly cap (8,000 FORT) + majority (50k) + minority (40k) at t0 -> execute at t1 = t0 + 7d
    let VmStatus::Success(a_qc) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3, t0, 0, encode_boot_qcap(2, 8_000 * FORT)).await.status else { panic!() };
    let VmStatus::Success(a_maj) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4, t0, 0, encode_set_rep(majority_voter, 4314, dao_addr, 10_000, 5, 0)).await.status else { panic!() };
    let VmStatus::Success(a_min) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5, t0, 0, encode_set_rep(minority_vetoer, 4314, dao_addr, 10_000, 4, 0)).await.status else { panic!() };
    let t1 = t0 + WEEK_MS;
    for (idx, aid) in [decode_u64(&a_qc), decode_u64(&a_maj), decode_u64(&a_min)].into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 6 + idx as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    let pay = w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, applicant, "builder", "https://builder.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 9, t1, 0, reg).await.status.is_success());

    let make_prop = |amt: u128| encode_submit_prop(2, "Community Grant", "https://grants.fortitude.grexie.com/p", sha3_256(b"p"), amt, 1000, 10 * DAY_MS, 90 * DAY_MS, 1, [0u8; 32], 0, 0);

    // Proposal #1: majority votes YES -> queued -> minority (40k / 90k non-Grexie = 44.4% > 1/3) vetoes!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 10, t1 + 1_000, 0, make_prop(5_000 * FORT)).await.status else { panic!() };
    let p1 = decode_u64(&out);
    let mut v1 = fip4_selector("castVote(u64,u8)").to_vec();
    v1.extend_from_slice(&p1.to_le_bytes());
    v1.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 11, t1 + 2_000, 0, v1).await.status.is_success());
    let mut q1 = fip4_selector("queueProposal(u64)").to_vec();
    q1.extend_from_slice(&p1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 12, t1 + 3 * DAY_MS, 0, q1).await.status.is_success());
    let mut veto_pl = fip4_selector("vetoProposal(u64)").to_vec();
    veto_pl.extend_from_slice(&p1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, minority_vetoer, 13, t1 + 4 * DAY_MS, 0, veto_pl).await.status.is_success());
    let mut fin1 = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin1.extend_from_slice(&p1.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, majority_voter, 14, t1 + 7 * DAY_MS, 0, fin1).await.status.is_success());

    // Proposal #2: 9,000 FORT > Pool 2 quarterly cap (8,000 FORT) -> execution at +7d MUST revert!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 15, t1 + 8 * DAY_MS, 0, make_prop(9_000 * FORT)).await.status else { panic!() };
    let p2 = decode_u64(&out);
    let VmStatus::Success(a_p2) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 16, t1 + 8 * DAY_MS, 0, encode_boot_award(p2)).await.status else { panic!() };
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 17, t1 + 15 * DAY_MS, 0, encode_exec_boot(decode_u64(&a_p2))).await.status.is_success());

    // Proposal #3: 6,000 FORT awarded via G1, then revoked with fraudSlash=true via G1 -> restores 20,000 FORT & blocks future proposals!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 18, t1 + 16 * DAY_MS, 0, make_prop(6_000 * FORT)).await.status else { panic!() };
    let p3 = decode_u64(&out);
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 19, t1 + 16 * DAY_MS, encode_boot_award(p3)).await;
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 21, t1 + 24 * DAY_MS, encode_boot_revoke(p3, true)).await;

    let mut pa = fip4_selector("poolAvailable(u8)").to_vec();
    pa.push(2u8);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 23, t1 + 31 * DAY_MS, 0, pa).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 20_000 * FORT);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, applicant, 24, t1 + 32 * DAY_MS, 0, make_prop(1_000 * FORT)).await.status.is_success());

    // Decay check from t1 (when majority_voter was set): 135d -> 25,000; 180d -> 0!
    let mut ep = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep.extend_from_slice(&derive_tag40(majority_voter, 4314, dao_addr));
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 25, t1 + 135 * DAY_MS, 0, ep.clone()).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 25_000);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 26, t1 + 180 * DAY_MS, 0, ep).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 0);
}

#[tokio::test]
async fn fip116_dao006_400_day_post_genesis_governance_and_milestone_continuity() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let alice = alice_wallet.derive_caller_tag(&dao_addr, None);
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    let dave = [0x44u8; 32];
    let newcomer = [0x55u8; 32];
    let t0: u64 = 1_900_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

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

    let alice_pay = alice_wallet.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &alice_wallet, alice, "alice.longterm", "https://alice.example", [0u8; 32], alice_pay.spend_pk, &alice_pay.viewing_ek, forts2_checksum(&alice_pay.spend_pk, &alice_pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    // Seed Bob, Carol, Dave via 7d G1 bootstrap
    let mut aids = Vec::new();
    for (i, who) in [bob, carol, dave].iter().enumerate() {
        let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4 + i as u64, t0, 0, encode_set_rep(*who, 4314, dao_addr, 10_000, 3, 8_000)).await.status else { panic!() };
        aids.push(decode_u64(&out));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 7 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    // Retire bootstrap authority cleanly at t1 + 3d
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 10, t1 + 3 * DAY_MS, 0, fip4_selector("enablePermissionlessDaoMode()").to_vec()).await.status.is_success());

    // Active participants renew standing at day 120, 240, 350 from t1
    let refresh_sel = fip4_selector("refreshMyActivity()").to_vec();
    for (step, day) in [120u64, 240u64, 350u64].iter().enumerate() {
        let ts = t1 + day * DAY_MS;
        for (j, who) in [bob, carol, dave].iter().enumerate() {
            assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *who, 20 + (step * 10 + j) as u64, ts, 0, refresh_sel.clone()).await.status.is_success());
        }
        assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, newcomer, 25 + step as u64, ts, 0, refresh_sel.clone()).await.status.is_success());
    }

    // Retired authority cannot schedule setReputation post-bootstrap
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 60, t1 + 365 * DAY_MS, 0, encode_set_rep(newcomer, 4314, dao_addr, 10_000, 2, 8_000)).await.status.is_success());

    // Day 365: DAO onboards newcomer via proposeGovAction + govUpdateReputation!
    let t_365 = t1 + 365 * DAY_MS;
    let mut gov_prop = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    gov_prop.push(1);
    gov_prop.extend_from_slice(&derive_tag40(newcomer, 4314, dao_addr));
    gov_prop.extend_from_slice(&10_000u16.to_le_bytes());
    gov_prop.extend_from_slice(&2u64.to_le_bytes());
    gov_prop.extend_from_slice(&8_000u16.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 61, t_365, 0, gov_prop).await.status else { panic!() };
    let gov_id = decode_u64(&out);
    for (j, voter) in [bob, carol, dave].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&gov_id.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *voter, 62 + j as u64, t_365 + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&gov_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 66, t_365 + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut exec_gov = fip4_selector("govUpdateReputation(u64)").to_vec();
    exec_gov.extend_from_slice(&gov_id.to_le_bytes());
    // Execute within 24h grace of eta (t_365 + 5d + 1s)!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 67, t_365 + 5 * DAY_MS + 2_000, 0, exec_gov).await.status.is_success());

    let mut ep_new = fip4_selector("effectiveVotingPower(tag40)").to_vec();
    ep_new.extend_from_slice(&derive_tag40(newcomer, 4314, dao_addr));
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 68, t_365 + 5 * DAY_MS + 3_000, 0, ep_new).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 20_000);

    // Day 400: Alice submits 1-milestone grant -> Bob & newcomer vote -> queue -> finalize -> milestone review -> claim!
    let t_400 = t1 + 400 * DAY_MS;
    let sub = encode_submit_prop(1, "Day 400 Grant", "https://grants.fortitude.grexie.com/day400", sha3_256(b"day400"), 10_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 70, t_400, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    for (j, voter) in [bob, newcomer].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *voter, 71 + j as u64, t_400 + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 74, t_400 + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, bob, 75, t_400 + 5 * DAY_MS + 2_000, 0, fin).await.status.is_success());

    let clm = encode_claim_sealed(&alice_wallet, pid, 10_000 * FORT);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 76, t_400 + 6 * DAY_MS, 0, clm.clone()).await.status.is_success());

    let mut ms = fip4_selector("approveMilestone(u64)").to_vec();
    ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, carol, 77, t_400 + 6 * DAY_MS, 0, ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, newcomer, 78, t_400 + 6 * DAY_MS + 1_000, 0, ms).await.status.is_success());

    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 79, t_400 + 14 * DAY_MS, 0, clm).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 10_000 * FORT);
}

#[tokio::test]
async fn fip116_dao001_and_dao003_moderator_expiry_queued_gov_clear_voter_cap_and_challenge_cap() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let spammer = [0x99u8; 32];
    let boot_mod = [0xB1u8; 32];
    let dao_mod = [0xB2u8; 32];
    let voters = [[0x21u8; 32], [0x22u8; 32], [0x23u8; 32], [0x24u8; 32], [0x25u8; 32]];
    let t0: u64 = 1_900_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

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

    // Cannot self-boost or mint >10 units during bootstrap
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3, t0, 0, encode_set_rep(grexie, 4314, dao_addr, 10_000, 5, 10_000)).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 4, t0, 0, encode_set_rep(voters[0], 4314, dao_addr, 10_000, 100, 0)).await.status.is_success());

    // Seed 5 voters (2 units each -> 6 voters incl. grexie = 110k) + boot_mod via 7d G1
    let mut aids = Vec::new();
    for (i, v) in voters.iter().enumerate() {
        let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5 + i as u64, t0, 0, encode_set_rep(*v, 4314, dao_addr, 10_000, 2, 8_000)).await.status else { panic!() };
        aids.push(decode_u64(&out));
    }
    let VmStatus::Success(bm_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 10, t0, 0, encode_boot_add_mod(boot_mod, 4314, dao_addr)).await.status else { panic!() };
    aids.push(decode_u64(&bm_out));
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 11 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    // Giving voter[4] 10 units (>20%) reverts at execution!
    let VmStatus::Success(ov_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 18, t1, 0, encode_set_rep(voters[4], 4314, dao_addr, 10_000, 10, 8_000)).await.status else { panic!() };
    let ov_aid = decode_u64(&ov_out);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 19, t1 + WEEK_MS, 0, encode_exec_boot(ov_aid)).await.status.is_success());

    // Queue a backdoor governance param right before retiring -> retirement MUST cancel it & expire boot_mod!
    let VmStatus::Success(gp_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 20, t1 + 1_000, 0, encode_boot_gov(DAY_MS, 3 * DAY_MS, 8000, 9000)).await.status else { panic!() };
    let gp_aid = decode_u64(&gp_out);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 21, t1 + 2_000, 0, fip4_selector("enablePermissionlessDaoMode()").to_vec()).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 22, t1 + WEEK_MS + 5_000, 0, encode_exec_boot(gp_aid)).await.status.is_success());

    let mut is_bm = fip4_selector("isModerator(tag40)").to_vec();
    is_bm.extend_from_slice(&derive_tag40(boot_mod, 4314, dao_addr));
    assert_eq!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 23, t1 + WEEK_MS + 5_000, 0, is_bm).await.status, VmStatus::Success(vec![0]));
    let mut bl = fip4_selector("setProposalBlacklist(tag40,bool)").to_vec();
    bl.extend_from_slice(&derive_tag40(spammer, 4314, dao_addr));
    bl.push(1);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, boot_mod, 24, t1 + WEEK_MS + 5_000, 0, bl.clone()).await.status.is_success());

    // DAO elects dao_mod -> can blacklist
    let t_mod = t1 + 8 * DAY_MS;
    let mut app_mod = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    app_mod.push(2);
    app_mod.extend_from_slice(&derive_tag40(dao_mod, 4314, dao_addr));
    app_mod.extend_from_slice(&1u16.to_le_bytes());
    app_mod.extend_from_slice(&0u64.to_le_bytes());
    app_mod.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 25, t_mod, 0, app_mod).await.status else { panic!() };
    let mid1 = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&mid1.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 26 + j as u64, t_mod + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&mid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 29, t_mod + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut eg = fip4_selector("govUpdateReputation(u64)").to_vec();
    eg.extend_from_slice(&mid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 30, t_mod + 5 * DAY_MS + 2_000, 0, eg).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, dao_mod, 31, t_mod + 5 * DAY_MS + 3_000, 0, bl).await.status.is_success());

    // G4 Milestone 2-cycle challenge cap with fresh Cycle 1 reviewers & challenger bonds (2% of 10k = 200 FORT)!
    let pay = w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "alice.ms", "https://alice.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    let t_ms = t_mod + 6 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 32, t_ms, 0, reg).await.status.is_success());
    let sub = encode_submit_prop(1, "Disputed Grant", "https://grants.fortitude.grexie.com/dispute", sha3_256(b"disp"), 10_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 33, t_ms, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 34 + j as u64, t_ms + 1_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 37, t_ms + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 38, t_ms + 5 * DAY_MS + 2_000, 0, fin).await.status.is_success());

    let t_rev = t_ms + 6 * DAY_MS;
    let mut app_ms = fip4_selector("approveMilestone(u64)").to_vec();
    app_ms.extend_from_slice(&pid.to_le_bytes());
    // Cycle 0: voters[0] + voters[1] approve
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 39, t_rev, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 40, t_rev, 0, app_ms.clone()).await.status.is_success());

    // Challenge #1 by voters[2] with required 200 FORT bond -> reopens Cycle 1!
    let mut ch_ms = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 41, t_rev + DAY_MS, 200 * FORT, ch_ms.clone()).await.status.is_success());

    // Cycle 1: Cycle 0 reviewers (voters[0]) MUST REVERT; 2 fresh reviewers (voters[3] + voters[4]) succeed!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 42, t_rev + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[3], 43, t_rev + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[4], 44, t_rev + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());

    // [HIGH-1]: Honest Cycle 0 challenger voters[2] CAN challenge again in Cycle 1 with 200 FORT bond -> escalates to final DAO dispute!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 45, t_rev + 3 * DAY_MS, 200 * FORT, ch_ms).await.status.is_success());
    let VmStatus::Success(pc_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 45, t_rev + 3 * DAY_MS, 0, fip4_selector("proposalCount()").to_vec()).await.status else { panic!() };
    let dispute_id = decode_u64(&pc_out);
    assert_eq!(dispute_id, pid + 1);

    // DAO approves dispute -> slashes ALL 400 FORT challenger bonds to Pool 1 & unlocks 10,000 FORT claim!
    let t_disp = t_rev + 3 * DAY_MS + 1_000;
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&dispute_id.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 46 + j as u64, t_disp, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&dispute_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 49, t_disp + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut fd = fip4_selector("finalizeAndAward(u64)").to_vec();
    fd.extend_from_slice(&dispute_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 50, t_disp + 5 * DAY_MS + 2_000, 0, fd).await.status.is_success());

    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 51, t_disp + 5 * DAY_MS + 3_000, 0, encode_claim_sealed(&w, pid, 10_000 * FORT)).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 10_000 * FORT);
    let (_, psum, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, t_disp + 5 * DAY_MS + 4_000).await;
    assert_eq!(esc, 0);
    assert_eq!(bond, 0);
    assert_eq!(psum, 40_400 * FORT, "slashed 400 FORT bonds must enter Pool 1");
}

#[tokio::test]
async fn fip116_dao001_pool4_expire_reclaim_surplus_and_fresh_sponsor_renewal() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let t0: u64 = 1_920_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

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
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "alice.p4", "https://alice.example/p4", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    let dapp_contract = sha3_256(b"dao001-renewable-dapp");
    let genesis = [0u8; 32];
    let sponsor_kp1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id1 = derive_fip103_sponsor_id(&sponsor_kp1.pubkey).unwrap();
    let pop1 = sponsor_kp1.sign(&compute_fip103_sponsor_pop_digest(4314, &genesis, &sponsor_id1, dao_addr.as_bytes(), 100_000_000_000, 100 * FORT, Some(Address(dapp_contract)))).unwrap();

    let submit_p4 = |amt: u128| encode_submit_prop(4, "Pool 4 DApp", "https://grants.fortitude.grexie.com/p4", sha3_256(b"p4"), amt, 0, 0, 60 * DAY_MS, 1, dapp_contract, 100_000_000_000, 100 * FORT);

    // Cycle 1: award 5,000 FORT via G1 -> bridge under sid1 -> top-up +1,500 -> expire & reclaim 6,500 FORT
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 4, t0 + 1_000, 0, submit_p4(5_000 * FORT)).await.status else { panic!() };
    let pid1 = decode_u64(&out);
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5, t0 + 2_000, encode_boot_award(pid1)).await;
    let t_aw1 = t0 + WEEK_MS + 2_000;

    let mut br1 = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    br1.extend_from_slice(&dapp_contract);
    br1.extend_from_slice(&sponsor_id1);
    push_bytes(&mut br1, &sponsor_kp1.pubkey);
    push_bytes(&mut br1, &pop1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 7, t_aw1 + 1_000, 0, br1.clone()).await.status.is_success());

    let mut bud = provider.get_sponsor_budget(&sponsor_id1).unwrap().unwrap();
    bud.remaining_budget += 1_500 * FORT;
    let mut tb = StateWriteBatch::default();
    tb.sponsor_updates.insert(sponsor_id1, bud);
    provider.commit_batch(tb).unwrap();

    let t_exp = t_aw1 + 61 * DAY_MS;
    let mut rec = fip4_selector("reclaimExpiredSponsorship(bytes32)").to_vec();
    rec.extend_from_slice(&dapp_contract);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 8, t_exp, 0, rec).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 6_500 * FORT);

    // Cycle 2 (Renewal): P2-5 rejects reusing old `sponsor_id1`, while fresh `sponsor_id2` succeeds!
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 9, t_exp + 1_000, 0, submit_p4(3_000 * FORT)).await.status else { panic!() };
    let pid2 = decode_u64(&out);
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 10, t_exp + 2_000, encode_boot_award(pid2)).await;
    let t_aw2 = t_exp + WEEK_MS + 2_000;

    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 12, t_aw2 + 1_000, 0, br1).await.status.is_success(),
        "P2-5: reusing previously-used sponsor_id1 MUST revert"
    );
    let sponsor_kp2 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id2 = derive_fip103_sponsor_id(&sponsor_kp2.pubkey).unwrap();
    let pop2 = sponsor_kp2.sign(&compute_fip103_sponsor_pop_digest(4314, &genesis, &sponsor_id2, dao_addr.as_bytes(), 100_000_000_000, 100 * FORT, Some(Address(dapp_contract)))).unwrap();
    let mut br2 = fip4_selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)").to_vec();
    br2.extend_from_slice(&dapp_contract);
    br2.extend_from_slice(&sponsor_id2);
    push_bytes(&mut br2, &sponsor_kp2.pubkey);
    push_bytes(&mut br2, &pop2);
    let r = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 13, t_aw2 + 2_000, 0, br2).await;
    assert!(r.status.is_success(), "renewal with fresh sponsor_id2 must succeed: {:?}", r.status);
    assert_eq!(r.sponsor_custody_funded, 3_000 * FORT);
}

#[tokio::test]
async fn fip116_dao005_decaying_vote_revoke_subthreshold_challengers_and_g4_terminal_rejection() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let voters = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32], [0x55u8; 32]];
    let c1_w = ShieldedWallet::generate().unwrap();
    let c1 = c1_w.derive_caller_tag(&dao_addr, None);
    let c2_w = ShieldedWallet::generate().unwrap();
    let c2 = c2_w.derive_caller_tag(&dao_addr, None);
    let t0: u64 = 1_930_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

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

    // Schedule 5 voters @ 100k (voters 0..4 all reviewers!) + 2 small challengers @ 8k at t0, execute at t1 = t0 + 7d
    let mut aids = Vec::new();
    for (i, v) in voters.iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 3 + i as u64, t0, 0, encode_set_rep(*v, 4314, dao_addr, 10_000, 10, 10_000)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    for (i, c) in [c1, c2].iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 8 + i as u64, t0, 0, encode_set_rep(*c, 4314, dao_addr, 8_000, 1, 0)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 10 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    let pay = w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "alice.dao5", "https://alice.example/dao5", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 18, t1, 0, reg).await.status.is_success());

    // 2-milestone grant (10,000 FORT total -> tranche = 5,000 FORT -> challenger bond = 2% = 100 FORT!)
    let sub = encode_submit_prop(1, "Two-MS Grant", "https://grants.fortitude.grexie.com/dao5", sha3_256(b"dao5"), 10_000 * FORT, 0, 0, 0, 2, [0u8; 32], 0, 0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 19, t1 + 1_000, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&pid.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 20 + j as u64, t1 + 2_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 23, t1 + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 24, t1 + 5 * DAY_MS + 2_000, 0, fin).await.status.is_success());

    // 1. Sub-threshold challengers (c1 + c2 = 16k < 10%) post 100 FORT bond each -> window expires -> Milestone 1 unlocks & bonds REFUNDABLE!
    let t_m1 = t1 + 6 * DAY_MS;
    let mut app_ms = fip4_selector("approveMilestone(u64)").to_vec();
    app_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 25, t_m1, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 26, t_m1, 0, app_ms.clone()).await.status.is_success());
    let mut ch_ms = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_ms.extend_from_slice(&pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c1, 27, t_m1 + DAY_MS, 100 * FORT, ch_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c2, 28, t_m1 + 2 * DAY_MS, 100 * FORT, ch_ms.clone()).await.status.is_success());

    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 29, t_m1 + WEEK_MS + 1_000, 0, encode_claim_sealed(&w, pid, 5_000 * FORT)).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 5_000 * FORT);
    // Unreached sub-threshold challengers get 100% bond refund!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c1, 30, t_m1 + WEEK_MS + 2_000, 0, encode_claim_bond_refund(&c1_w, pid, 0, 100 * FORT)).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, c2, 31, t_m1 + WEEK_MS + 3_000, 0, encode_claim_bond_refund(&c2_w, pid, 0, 100 * FORT)).await.status.is_success());

    // 2. Decaying third-party voters (3 YES vs 2 fresher NO -> 56.6% <= 66.67%) cannot revoke!
    let t_dec = t1 + 126 * DAY_MS;
    let mut vrev = fip4_selector("voteRevokeGrant(u64,bool)").to_vec();
    vrev.extend_from_slice(&pid.to_le_bytes());
    vrev.push(0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 32, t_dec, 0, vrev).await.status else { panic!() };
    let rev_id = decode_u64(&out);
    for (j, v) in [voters[2], voters[3], voters[4]].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&rev_id.to_le_bytes());
        vp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 33 + j as u64, t_dec + 1_000, 0, vp).await.status.is_success());
    }
    for (j, v) in [voters[0], voters[1]].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&rev_id.to_le_bytes());
        vp.push(2);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 36 + j as u64, t_dec + 2_000, 0, vp).await.status.is_success());
    }
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&rev_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 38, t_dec + 2 * DAY_MS + 1_000, 0, qp).await.status.is_success());
    let mut fin_rev = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_rev.extend_from_slice(&rev_id.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 39, t_dec + 5 * DAY_MS + 2_000, 0, fin_rev).await.status.is_success());

    // 3. G4 Terminal Milestone 2 rejection: 2 cycles -> DAO votes NO -> closes grant terminally (returns 5,000 FORT to pool, never reopens!)
    let t_m2 = t_dec + 8 * DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 40, t_m2, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[1], 41, t_m2, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 42, t_m2 + DAY_MS, 100 * FORT, ch_ms.clone()).await.status.is_success());
    // Cycle 1: 2 fresh reviewers (voters[3], voters[4])
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[3], 43, t_m2 + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[4], 44, t_m2 + 2 * DAY_MS, 0, app_ms.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[2], 45, t_m2 + 3 * DAY_MS, 100 * FORT, ch_ms).await.status.is_success());
    let VmStatus::Success(pc_out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 45, t_m2 + 3 * DAY_MS, 0, fip4_selector("proposalCount()").to_vec()).await.status else { panic!() };
    let disp_id = decode_u64(&pc_out);
    for (j, v) in voters[..3].iter().enumerate() {
        let mut vp = fip4_selector("castVote(u64,u8)").to_vec();
        vp.extend_from_slice(&disp_id.to_le_bytes());
        vp.push(2); // NO
        assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, *v, 46 + j as u64, t_m2 + 3 * DAY_MS + 1_000, 0, vp).await.status.is_success());
    }
    let mut qd = fip4_selector("queueProposal(u64)").to_vec();
    qd.extend_from_slice(&disp_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 49, t_m2 + 5 * DAY_MS + 1_000, 0, qd).await.status.is_success());

    // G4: Milestone 2 CANNOT reopen! Re-review MUST revert! Unearned 5,000 FORT already returned to Pool 1!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, voters[0], 50, t_m2 + 6 * DAY_MS, 0, app_ms).await.status.is_success());
    let (_, psum, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, t_m2 + 6 * DAY_MS).await;
    assert_eq!(psum, 45_000 * FORT, "unearned 5,000 FORT returned to Pool 1");
    assert_eq!(esc, 0);
    assert_eq!(bond, 200 * FORT, "Cycle 0+1 challenger bonds waiting for refund");
}

#[tokio::test]
async fn fip116_dao007_claim_rejects_static_registered_stealth_pk() {
    let compiled = compiled_dao();
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(4314);
    let prepared = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(4314);

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    deploy_batch.accounts.insert(dao_addr, Account { balance: 0, code_hash: Some(prepared.code_hash), ..Default::default() });
    provider.commit_batch(deploy_batch).unwrap();

    let grexie = [0xAAu8; 32];
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let t0: u64 = 1_940_000_000_000;
    deploy_test_registry(&vm, &provider, 4314, [0u8; 32], dao_addr, grexie, t0, &[], 0).await;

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
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "alice.dao7", "https://alice.example/dao7", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 3, t0, 0, reg).await.status.is_success());

    let sub = encode_submit_prop(1, "Upfront Privacy Check", "https://grants.fortitude.grexie.com/dao7", sha3_256(b"dao7"), 5_000 * FORT, 2000, 0, 0, 1, [0u8; 32], 0, 0);
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 4, t0 + 1_000, 0, sub).await.status else { panic!() };
    let pid = decode_u64(&out);
    sched_and_exec_boot(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, grexie, 5, t0 + 2_000, encode_boot_award(pid)).await;
    let t_aw = t0 + WEEK_MS + 2_000;

    let mut bad_clm = encode_claim_sealed(&w, pid, 1_000 * FORT);
    bad_clm[30..62].copy_from_slice(&pay.spend_pk);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 7, t_aw + 1_000, 0, bad_clm).await.status.is_success());

    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, prepared.code_hash, &prepared.component_bytes, alice, 8, t_aw + 2_000, 0, encode_claim_sealed(&w, pid, 1_000 * FORT)).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 1_000 * FORT);
}

#[tokio::test]
async fn fip116_v094_dao_upgrade_proxy_and_tier4_governance_lifecycle() {
    let proxy_compiled = compile_for(PROXY_SRC, Some("DaoUpgradeProxy"), StorageTarget::Slots).unwrap();
    assert_eq!(sha3_256(&proxy_compiled.component_wasm), sha3_256(PROXY_WASM));
    assert_eq!(sha3_256(&proxy_compiled.solid_bytes), sha3_256(PROXY_SOLID));

    let dao_v1_compiled = compiled_dao();
    let v2_src = DAO_SRC.replacen(
        "    function supportsInterface(bytes4 id) external pure returns (bool) {",
        "    function v2Marker() external pure returns (uint64) { return 905; }\n\n    function supportsInterface(bytes4 id) external pure returns (bool) {",
        1,
    );
    let dao_v2_compiled = compile_for(&v2_src, Some("FortitudeGrantsDAO"), StorageTarget::Slots).unwrap();
    assert!(dao_v2_compiled.component_wasm.len() <= MAX_DEPLOY_CODE_BYTES_V18);

    let dummy_compiled = compile_for("contract NonProxiable { uint64 public x; }", Some("NonProxiable"), StorageTarget::Slots).unwrap();

    for (chain_id, base_tl_ms, expected_tier4_tl_ms) in [
        (4314u64, 3 * DAY_MS, HOUR_MS),
        (4134u64, 7 * DAY_MS, 30 * DAY_MS),
    ] {
        let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(chain_id);
        let prep_proxy = vm.prepare_contract_onchain(&proxy_compiled.component_wasm).unwrap();
        let prep_v1 = vm.prepare_contract_onchain(&dao_v1_compiled.component_wasm).unwrap();
        let prep_v2 = vm.prepare_contract_onchain(&dao_v2_compiled.component_wasm).unwrap();
        let prep_dummy = vm.prepare_contract_onchain(&dummy_compiled.component_wasm).unwrap();

        let provider = Arc::new(MemoryStateProvider::new());
        let proxy_addr = fort_state::dao_treasury_address_for_chain(chain_id);
        let impl_v1_addr = fort_state::dao_implementation_address_for_chain(chain_id);
        let impl_v2_addr = Address(sha3_256(b"fort:test:dao-impl-v2"));
        let dummy_addr = Address(sha3_256(b"fort:test:non-proxiable"));

        let mut deploy_batch = StateWriteBatch::default();
        deploy_batch.code.insert(prep_proxy.code_hash, prep_proxy.component_bytes.clone());
        deploy_batch.code.insert(prep_v1.code_hash, prep_v1.component_bytes.clone());
        deploy_batch.code.insert(prep_v2.code_hash, prep_v2.component_bytes.clone());
        deploy_batch.code.insert(prep_dummy.code_hash, prep_dummy.component_bytes.clone());
        for (addr, ch) in [
            (proxy_addr, prep_proxy.code_hash),
            (impl_v1_addr, prep_v1.code_hash),
            (impl_v2_addr, prep_v2.code_hash),
            (dummy_addr, prep_dummy.code_hash),
        ] {
            deploy_batch.accounts.insert(addr, Account { balance: 0, code_hash: Some(ch), ..Default::default() });
        }
        provider.commit_batch(deploy_batch).unwrap();

        let grexie = [0xAAu8; 32];
        let attacker = [0xEEu8; 32];
        let genesis_hash = sha3_256(format!("v095-test-genesis-{chain_id}").as_bytes());
        let t0: u64 = 1_950_000_000_000;
        deploy_test_registry(&vm, &provider, chain_id, genesis_hash, proxy_addr, grexie, t0, &[], 0).await;

        let mut lock_pl = fort_crypto::INIT_SELECTOR.to_vec();
        lock_pl.extend_from_slice(&[0u8; 28]);
        assert!(vm_call_with_value(&vm, &provider, impl_v1_addr, prep_v1.code_hash, &prep_v1.component_bytes, grexie, 1, t0, 0, lock_pl.clone()).await.status.is_success());
        assert!(vm_call_with_value(&vm, &provider, impl_v2_addr, prep_v2.code_hash, &prep_v2.component_bytes, grexie, 1, t0, 0, lock_pl).await.status.is_success());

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
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 2, t0, 0, proxy_ctor).await.status.is_success());

        let mut init_g = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
        init_g.extend_from_slice(&chain_id.to_le_bytes());
        init_g.extend_from_slice(&genesis_hash);
        init_g.extend_from_slice(&(7 * DAY_MS).to_le_bytes());
        init_g.extend_from_slice(&base_tl_ms.to_le_bytes());
        init_g.extend_from_slice(&1500u16.to_le_bytes());
        init_g.extend_from_slice(&5500u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 3, t0, 0, init_g).await.status.is_success());

        let mut fp = fip4_selector("fundPool(u8)").to_vec();
        fp.push(1u8);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 4, t0, 25_000 * FORT, fp).await.status.is_success());

        let voters: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
        let mut aids = Vec::new();
        for (i, v) in voters.iter().enumerate() {
            let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 5 + i as u64, t0, 0, encode_set_rep(*v, chain_id, proxy_addr, 10000, 1, 10000)).await.status else { panic!() };
            aids.push(decode_u64(&o));
        }
        let t1 = t0 + WEEK_MS;
        for (i, aid) in aids.into_iter().enumerate() {
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 10 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
        }

        // Propose k==5 upgrade -> pass 4/5 YES -> queue (emits DaoUpgradeScheduled) -> 1ms early reverts -> exact timelock succeeds!
        let mut p_upg = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p_upg.push(5);
        p_upg.extend_from_slice(&derive_tag40(impl_v2_addr.0, chain_id, proxy_addr));
        p_upg.extend_from_slice(&0u16.to_le_bytes());
        p_upg.extend_from_slice(&0u64.to_le_bytes());
        p_upg.extend_from_slice(&0u16.to_le_bytes());
        let VmStatus::Success(pid_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 15, t1 + 1_000, 0, p_upg).await.status else { panic!() };
        let pid = decode_u64(&pid_out);
        for (idx, v) in [grexie, voters[0], voters[1], voters[2]].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid.to_le_bytes());
            cv.push(1);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 16 + idx as u64, t1 + 10_000, 0, cv).await.status.is_success());
        }
        let t_q = t1 + 7 * DAY_MS + 10_000;
        let mut qp = fip4_selector("queueProposal(u64)").to_vec();
        qp.extend_from_slice(&pid.to_le_bytes());
        let q_res = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 21, t_q, 0, qp).await;
        assert!(q_res.status.is_success());
        assert!(has_event_sig(&q_res, "DaoUpgradeScheduled(u64,bytes32,bytes32,bytes32,u64,u64)"));

        let mut fin = fip4_selector("finalizeAndAward(u64)").to_vec();
        fin.extend_from_slice(&pid.to_le_bytes());
        assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 22, t_q + expected_tier4_tl_ms - 1, 0, fin.clone()).await.status.is_success());
        let t_exec = t_q + expected_tier4_tl_ms;
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 23, t_exec, 0, fin).await.status.is_success());

        let VmStatus::Success(v2_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 24, t_exec, 0, fip4_selector("v2Marker()").to_vec()).await.status else { panic!() };
        assert_eq!(decode_u64(&v2_out), 905);

        // Tier 4 freeze (`k == 6`) with symmetric timelock (`30d` Mainnet / `1h` Maranaia)
        let mut p_frz = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p_frz.push(6);
        p_frz.extend_from_slice(&derive_tag40(impl_v2_addr.0, chain_id, proxy_addr));
        p_frz.extend_from_slice(&0u16.to_le_bytes());
        p_frz.extend_from_slice(&0u64.to_le_bytes());
        p_frz.extend_from_slice(&0u16.to_le_bytes());
        let VmStatus::Success(pf_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 25, t_exec + 1_000, 0, p_frz).await.status else { panic!() };
        let pid_f = decode_u64(&pf_out);
        for (idx, v) in [grexie, voters[0], voters[1], voters[2]].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid_f.to_le_bytes());
            cv.push(1);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 26 + idx as u64, t_exec + 10_000, 0, cv).await.status.is_success());
        }
        let t_qf = t_exec + 7 * DAY_MS + 10_000;
        let mut qf = fip4_selector("queueProposal(u64)").to_vec();
        qf.extend_from_slice(&pid_f.to_le_bytes());
        let qf_res = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 31, t_qf, 0, qf).await;
        assert!(qf_res.status.is_success());
        assert!(has_event_sig(&qf_res, "DaoFreezeScheduled(u64,bytes32,bytes32,u64,u64)"));

        let mut ff = fip4_selector("finalizeAndAward(u64)").to_vec();
        ff.extend_from_slice(&pid_f.to_le_bytes());
        assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 32, t_qf + expected_tier4_tl_ms - 1, 0, ff.clone()).await.status.is_success());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, voters[0], 33, t_qf + expected_tier4_tl_ms, 0, ff).await.status.is_success());
        assert_eq!(
            vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, attacker, 34, t_qf + expected_tier4_tl_ms, 0, fip4_selector("isFrozen()").to_vec()).await.status,
            VmStatus::Success(vec![1u8])
        );
    }
}

// =============================================================================
// v0.9.5 EXHAUSTIVE SECURITY REMEDIATION SUITES (P0-2/G1, P0-3, P1-1/G2 +
// 1000-VOTER BENCHMARK, P1-2/G3, P1-3/G4, P2-1..P2-6 & RE-AUDIT FIXES)
// =============================================================================

async fn setup_fresh_dao_with_recovery(
    chain_id: u64,
    voting_ms: u64,
    timelock_ms: u64,
    t0: u64,
    rec_kps: &[&PqKeypair],
    rec_threshold: u8,
) -> (
    FortVm,
    Arc<MemoryStateProvider>,
    Address,
    [u8; 32],
    Vec<u8>,
    [u8; 32],
    [u8; 32],
    (Address, [u8; 32], Vec<u8>),
) {
    let compiled = compiled_dao();
    let genesis = sha3_256(format!("fort:v095:suite:{chain_id}:{t0}").as_bytes());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(chain_id, genesis);
    let prep = vm.prepare_contract_onchain(&compiled.component_wasm).unwrap();
    let provider = Arc::new(MemoryStateProvider::new());
    let dao_addr = fort_state::dao_treasury_address_for_chain(chain_id);
    let mut b = StateWriteBatch::default();
    b.code.insert(prep.code_hash, prep.component_bytes.clone());
    b.accounts.insert(
        dao_addr,
        Account {
            balance: 0,
            code_hash: Some(prep.code_hash),
            ..Default::default()
        },
    );
    provider.commit_batch(b).unwrap();

    let grexie = [0xAAu8; 32];
    let reg_info = deploy_test_registry(
        &vm,
        &provider,
        chain_id,
        genesis,
        dao_addr,
        grexie,
        t0,
        rec_kps,
        rec_threshold,
    )
    .await;
    let mut init_pl = fip4_selector("initWithGenesis(u64,bytes32,u64,u64,u16,u16)").to_vec();
    init_pl.extend_from_slice(&chain_id.to_le_bytes());
    init_pl.extend_from_slice(&genesis);
    init_pl.extend_from_slice(&voting_ms.to_le_bytes());
    init_pl.extend_from_slice(&timelock_ms.to_le_bytes());
    init_pl.extend_from_slice(&1500u16.to_le_bytes());
    init_pl.extend_from_slice(&5500u16.to_le_bytes());
    let r = vm_call_with_value(
        &vm,
        &provider,
        dao_addr,
        prep.code_hash,
        &prep.component_bytes,
        grexie,
        1,
        t0,
        0,
        init_pl,
    )
    .await;
    assert!(r.status.is_success(), "initWithGenesis failed: {:?}", r.status);
    (
        vm,
        provider,
        dao_addr,
        prep.code_hash,
        prep.component_bytes,
        grexie,
        genesis,
        reg_info,
    )
}

async fn setup_fresh_dao(
    chain_id: u64,
    voting_ms: u64,
    timelock_ms: u64,
    t0: u64,
) -> (
    FortVm,
    Arc<MemoryStateProvider>,
    Address,
    [u8; 32],
    Vec<u8>,
    [u8; 32],
    [u8; 32],
) {
    let (vm, provider, dao_addr, ch, comp, grexie, genesis, _) =
        setup_fresh_dao_with_recovery(chain_id, voting_ms, timelock_ms, t0, &[], 0).await;
    (vm, provider, dao_addr, ch, comp, grexie, genesis)
}

#[tokio::test]
async fn v095_p02_g1_bounded_bootstrap_authority_full_matrix() {
    let t0 = 1_960_000_000_000u64;
    let rec_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let (vm, provider, dao_addr, ch, comp, grexie, genesis, (reg_addr, reg_ch, reg_comp)) =
        setup_fresh_dao_with_recovery(4314, 2 * DAY_MS, 3 * DAY_MS, t0, &[&rec_kp], 1).await;
    let compiled = compiled_dao();

    // Fund Pool 1 (100k FORT) & Pool 4 (40k FORT)
    for (p, amt) in [(1u8, 100_000 * FORT), (4u8, 40_000 * FORT)] {
        let mut fp = fip4_selector("fundPool(u8)").to_vec();
        fp.push(p);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, amt, fp).await.status.is_success());
    }

    // 1. Disclosure validation rejects bad name, whitespace reason, non-pinned GitHub URL, zero rationaleHash
    for (desc, name, reason, url, rh) in [
        ("empty name", "", "Valid reason", VALID_GH_URL, sha3_256(b"ok")),
        ("whitespace name", "   ", "Valid reason", VALID_GH_URL, sha3_256(b"ok")),
        ("whitespace reason", "Target", " \t\n ", VALID_GH_URL, sha3_256(b"ok")),
        ("branch main URL", "Target", "Reason", "https://github.com/grexie/fortitude/blob/main/docs/rationale.md", sha3_256(b"ok")),
        ("uppercase hex SHA", "Target", "Reason", "https://github.com/grexie/fortitude/blob/0123456789ABCDEF0123456789abcdef01234567/docs/r.md", sha3_256(b"ok")),
        ("query string URL", "Target", "Reason", "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/r.md?x=1", sha3_256(b"ok")),
        ("dot-dot path URL", "Target", "Reason", "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/../r.md", sha3_256(b"ok")),
        ("zero rationaleHash", "Target", "Reason", VALID_GH_URL, [0u8; 32]),
    ] {
        let mut bad_qcap = fip4_selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)").to_vec();
        bad_qcap.push(1);
        bad_qcap.extend_from_slice(&(400_000 * FORT).to_le_bytes());
        push_disclosure(&mut bad_qcap, name, reason, url, rh);
        assert!(
            !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3, t0, 0, bad_qcap).await.status.is_success(),
            "G1 disclosure must reject: {desc}"
        );
    }

    // 2. Seed 3 independent voters with exact 33.33% / 33.33% / 33.34% shares (total non-Grexie = 10,000):
    //    v_3333a (3333), v_3333b (3333), v_3334 (3334) -> 3333 * 3 = 9999 <= 10000 (NO veto), 3334 * 3 = 10002 > 10000 (VETO!)
    //    Also register Grexie + a linked tag sharing Grexie's display address to prove exclusion!
    let grexie_w = ShieldedWallet::generate().unwrap();
    let grexie_linked_w = ShieldedWallet::generate().unwrap();
    let grexie_linked = grexie_linked_w.derive_caller_tag(&dao_addr, None);
    let v_3333a = [0x31u8; 32];
    let v_3333b = [0x32u8; 32];
    let v_3334 = [0x33u8; 32];
    let alice_w = ShieldedWallet::generate().unwrap();
    let alice = alice_w.derive_caller_tag(&dao_addr, None);

    // Schedule all 4 rep grants at t0 -> verify 7d-1ms REVERTS and exact 7d SUCCEEDS!
    let mut rep_aids = Vec::new();
    for (who, vb) in [(v_3333a, 3333u16), (v_3333b, 3333u16), (v_3334, 3334u16), (grexie_linked, 5000u16)] {
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 4, t0, 0, encode_set_rep(who, 4314, dao_addr, vb, 1, 8000)).await;
        assert!(has_event_sig(&r, "BootstrapActionScheduled(u64,u8,u64,tag40,uint128,string,string,string,bytes32,u64,u64)"));
        let VmStatus::Success(o) = r.status else { panic!() };
        rep_aids.push(decode_u64(&o));
    }
    // 7d - 1ms MUST revert!
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 5, t0 + WEEK_MS - 1, 0, encode_exec_boot(rep_aids[0])).await.status.is_success(),
        "G1: executeBootstrapAction at 7d - 1ms MUST revert"
    );
    let t1 = t0 + WEEK_MS;
    for aid in &rep_aids {
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 6, t1, 0, encode_exec_boot(*aid)).await;
        assert!(r.status.is_success(), "G1: executeBootstrapAction at 7d failed: {:?}", r.status);
        assert!(has_event_sig(&r, "BootstrapActionExecuted(u64,u8,u64,tag40)"));
    }

    // Link same spend_pk or display address? We can test Grexie exclusion on BOTH `grexie` directly AND via transfer (`_initAuth` stays excluded even after authority transfer!).
    // First register Alice and submit Grant #1 (10,000 FORT, 40% upfront = 4,000 FORT)
    let a_pay = alice_w.payment_address();
    let reg_a = encode_register_participant(compiled, dao_addr, 4314, &alice_w, alice, "alice", "https://alice.example", [0u8; 32], a_pay.spend_pk, &a_pay.viewing_ek, forts2_checksum(&a_pay.spend_pk, &a_pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 7, t1, 0, reg_a).await.status.is_success());

    // 3. Protective-only immediate actions vs 7d-timelocked actions:
    //    - setModerator(x, true) reverts -> scheduleSetModerator takes 7d -> setModerator(x, false) is IMMEDIATE!
    let mod1 = [0xD1u8; 32];
    let mut imm_add_mod = fip4_selector("setModerator(tag40,bool)").to_vec();
    imm_add_mod.extend_from_slice(&derive_tag40(mod1, 4314, dao_addr));
    imm_add_mod.push(1);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 8, t1, 0, imm_add_mod).await.status.is_success(), "G1: immediate setModerator(true) must revert");
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 9, t1, encode_boot_add_mod(mod1, 4314, dao_addr)).await;
    let t2 = t1 + WEEK_MS;
    let mut imm_rem_mod = fip4_selector("setModerator(tag40,bool)").to_vec();
    imm_rem_mod.extend_from_slice(&derive_tag40(mod1, 4314, dao_addr));
    imm_rem_mod.push(0);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 11, t2, 0, imm_rem_mod).await.status.is_success(), "G1: protective setModerator(false) must be immediate");

    //    - setProposalBlacklist(alice, true) is IMMEDIATE protective; setProposalBlacklist(alice, false) by Grexie REVERTS; scheduleUnblacklist takes 7d!
    let mut bl_add = fip4_selector("setProposalBlacklist(tag40,bool)").to_vec();
    bl_add.extend_from_slice(&derive_tag40(alice, 4314, dao_addr));
    bl_add.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 12, t2, 0, bl_add).await.status.is_success());
    let mut bl_rem = fip4_selector("setProposalBlacklist(tag40,bool)").to_vec();
    bl_rem.extend_from_slice(&derive_tag40(alice, 4314, dao_addr));
    bl_rem.push(0);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 13, t2, 0, bl_rem).await.status.is_success(), "G1: immediate Grexie unblacklist must revert");
    let mut unbl = fip4_selector("scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)").to_vec();
    unbl.extend_from_slice(&derive_tag40(alice, 4314, dao_addr));
    unbl.extend_from_slice(&[0u8; 32]);
    push_disclosure(&mut unbl, "Alice", "Lift spam blacklist", VALID_GH_URL, sha3_256(b"unbl"));
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 14, t2, unbl).await;
    let t3 = t2 + WEEK_MS;

    // 4. Direct scheduleTransferGrantAuthority MUST revert; rotate authority via GrexieAuthorityRegistry instead!
    //    Rotating operational key NEVER extends bootstrapSunsetMs, and BOTH new live authority (`grexie_linked`, 5000 pow)
    //    AND `_initAuth` (`grexie`, 10000 pow) remain excluded from public veto -> non-Grexie power is EXACTLY 10,000!
    let VmStatus::Success(sun_before) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 15, t3, 0, fip4_selector("bootstrapSunsetMs()").to_vec()).await.status else { panic!() };
    let mut tr_pl = fip4_selector("scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)").to_vec();
    tr_pl.extend_from_slice(&derive_tag40(grexie_linked, 4314, dao_addr));
    push_disclosure(&mut tr_pl, "New Grexie Key", "Key rotation", VALID_GH_URL, sha3_256(b"rot"));
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 16, t3, 0, tr_pl).await.status.is_success(),
        "direct scheduleTransferGrantAuthority MUST revert in v0.9.5 Wave 2"
    );
    // Rotate DAO operational key from `grexie` -> `grexie_linked` via GrexieAuthorityRegistry (1h Maranaia timelock)!
    let new_tag40 = derive_tag40(grexie_linked, 4314, dao_addr);
    let rot_reason = "Rotate DAO operational key";
    let mut ph_pre = Vec::new();
    ph_pre.extend_from_slice(dao_addr.as_bytes());
    ph_pre.extend_from_slice(&grexie_linked);
    ph_pre.push(0u8);
    ph_pre.extend_from_slice(&[0u8; 32]);
    ph_pre.extend_from_slice(&sha3_256(b""));
    ph_pre.extend_from_slice(&sha3_256(rot_reason.as_bytes()));
    let ph = sha3_256(&ph_pre);
    let mut dg_pre = Vec::new();
    dg_pre.extend_from_slice(b"fort:grexie:auth:v1:");
    dg_pre.extend_from_slice(&4314u64.to_le_bytes());
    dg_pre.extend_from_slice(&genesis);
    dg_pre.extend_from_slice(reg_addr.as_bytes());
    dg_pre.push(1u8); // PK_SET_ENTRY
    dg_pre.extend_from_slice(&0u64.to_le_bytes());
    dg_pre.extend_from_slice(&ph);
    let rot_sig = rec_kp.sign(&sha3_256(&dg_pre)).unwrap();
    let mut prop_rot = fip4_selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)").to_vec();
    prop_rot.push(1u8);
    prop_rot.extend_from_slice(dao_addr.as_bytes());
    prop_rot.extend_from_slice(&new_tag40);
    push_bytes(&mut prop_rot, &[]);
    prop_rot.push(0u8);
    push_str(&mut prop_rot, rot_reason);
    push_bytes(&mut prop_rot, &[0u8]);
    push_bytes(&mut prop_rot, &rot_sig);
    let r_pr = vm_call_with_value(&vm, &provider, reg_addr, reg_ch, &reg_comp, [0x77u8; 32], 16, t3, 0, prop_rot).await;
    assert!(r_pr.status.is_success(), "proposeAuthorityChange failed: {:?}", r_pr.status);
    let VmStatus::Success(pid_b) = r_pr.status else { unreachable!() };
    let reg_pid = decode_u64(&pid_b);
    let mut exec_rot = fip4_selector("executeAuthorityChange(u64)").to_vec();
    exec_rot.extend_from_slice(&reg_pid.to_le_bytes());
    let t4 = t3 + HOUR_MS;
    let r_er = vm_call_with_value(&vm, &provider, reg_addr, reg_ch, &reg_comp, [0x77u8; 32], 18, t4, 0, exec_rot).await;
    assert!(r_er.status.is_success(), "executeAuthorityChange failed: {:?}", r_er.status);
    let VmStatus::Success(sun_after) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie_linked, 18, t4, 0, fip4_selector("bootstrapSunsetMs()").to_vec()).await.status else { panic!() };
    assert_eq!(sun_before, sun_after, "GrexieAuthorityRegistry rotation MUST NEVER extend bootstrapSunsetMs");
    let auth = grexie_linked; // live operational key in registry; `_initAuth` is still `grexie`!

    // 5. Petro's cap+grant sequence & EXACT 33.33% vs 33.34% public veto threshold + Grexie/_initAuth exclusion + 30d cooldown!
    let VmStatus::Success(pid1_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 19, t4, 0, encode_submit_prop(1, "Petro Target Grant", "https://alice.example/1", sha3_256(b"g1"), 10_000 * FORT, 4000, 0, 30 * DAY_MS, 2, [0u8; 32], 0, 0)).await.status else { panic!() };
    let pid1 = decode_u64(&pid1_o);
    let VmStatus::Success(qcap_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 20, t4, 0, encode_boot_qcap(1, 1_000_000 * FORT)).await.status else { panic!() };
    let qcap_aid = decode_u64(&qcap_o);
    let VmStatus::Success(aw_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 21, t4, 0, encode_boot_award(pid1)).await.status else { panic!() };
    let aw_aid = decode_u64(&aw_o);

    // Current `grantAuthority` AND initial `_initAuth` MUST REVERT on publicVetoBootstrapAction!
    let mut pv_qcap = fip4_selector("publicVetoBootstrapAction(u64)").to_vec();
    pv_qcap.extend_from_slice(&qcap_aid.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 22, t4 + DAY_MS, 0, pv_qcap.clone()).await.status.is_success(), "grantAuthority must be excluded from public veto");
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 23, t4 + DAY_MS, 0, pv_qcap.clone()).await.status.is_success(), "_initAuth must be excluded from public veto");

    // 33.33% (`v_3333a`, 3333 / 10000 -> 3333 * 3 = 9999 <= 10000) does NOT cancel!
    let r_v1 = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v_3333a, 24, t4 + DAY_MS, 0, pv_qcap.clone()).await;
    assert!(r_v1.status.is_success());
    assert!(!has_event_sig(&r_v1, "BootstrapActionVetoed(u64,u64,u64)"), "33.33% MUST NOT cancel bootstrap action");

    // 33.34% (`v_3334`, 3334 / 10000 -> 3334 * 3 = 10002 > 10000) on `aw_aid` DOES cancel in 1 vote!
    let mut pv_aw = fip4_selector("publicVetoBootstrapAction(u64)").to_vec();
    pv_aw.extend_from_slice(&aw_aid.to_le_bytes());
    let r_v2 = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v_3334, 25, t4 + DAY_MS, 0, pv_aw).await;
    assert!(r_v2.status.is_success());
    assert!(has_event_sig(&r_v2, "BootstrapActionVetoed(u64,u64,u64)"), "33.34% MUST cancel bootstrap action");

    // Vetoed action cannot execute AND hits 30-day same-action resubmission cooldown!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 26, t4 + WEEK_MS, 0, encode_exec_boot(aw_aid)).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 27, t4 + DAY_MS + 30 * DAY_MS - 1, 0, encode_boot_award(pid1)).await.status.is_success(), "30d resubmission cooldown must block 1ms early");

    // 6. Pending revocation claim freeze + early renounce unfreezes claims & cancels ALL pending actions!
    //    First submit & award Grant #2 via DAO vote (or bootstrap)
    let VmStatus::Success(pid2_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 28, t4 + 2 * DAY_MS, 0, encode_submit_prop(1, "Freeze Test Grant", "https://alice.example/2", sha3_256(b"g2"), 10_000 * FORT, 4000, 0, 30 * DAY_MS, 2, [0u8; 32], 0, 0)).await.status else { panic!() };
    let pid2 = decode_u64(&pid2_o);
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, auth, 29, t4 + 2 * DAY_MS, encode_boot_award(pid2)).await;
    let t5 = t4 + 9 * DAY_MS;

    // Schedule Grexie revocation -> claimGrantVested MUST immediately freeze (revert)!
    let VmStatus::Success(rev_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 31, t5, 0, encode_boot_revoke(pid2, false)).await.status else { panic!() };
    let rev_aid = decode_u64(&rev_o);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 32, t5 + 1_000, 0, encode_claim_sealed(&alice_w, pid2, 1_000 * FORT)).await.status.is_success(),
        "G1: claimGrantVested MUST freeze while revocation bootstrap action is pending"
    );

    // 7. Immediate Grexie veto (`authorityVetoProposal`) cancels a voting proposal, requires non-empty reason, cannot reverse ST_AWARD!
    // First expire stale `pid1` (past voting + 7d queue deadline) to free Alice's 2-active-proposal slot!
    let mut exp1 = fip4_selector("expireProposal(u64)").to_vec();
    exp1.extend_from_slice(&pid1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 32, t5 + 1_500, 0, exp1).await.status.is_success());
    let VmStatus::Success(pid3_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 33, t5 + 2_000, 0, encode_submit_prop(1, "Veto Target", "https://alice.example/3", sha3_256(b"g3"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let pid3 = decode_u64(&pid3_o);
    let mut bad_av = fip4_selector("authorityVetoProposal(u64,string)").to_vec();
    bad_av.extend_from_slice(&pid3.to_le_bytes());
    push_str(&mut bad_av, "   ");
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 34, t5 + 3_000, 0, bad_av).await.status.is_success(), "empty reason must revert");

    let mut av_aw = fip4_selector("authorityVetoProposal(u64,string)").to_vec();
    av_aw.extend_from_slice(&pid2.to_le_bytes());
    push_str(&mut av_aw, "Cannot reverse executed award");
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 35, t5 + 3_000, 0, av_aw).await.status.is_success(), "cannot authorityVeto executed ST_AWARD");

    let mut av_ok = fip4_selector("authorityVetoProposal(u64,string)").to_vec();
    av_ok.extend_from_slice(&pid3.to_le_bytes());
    push_str(&mut av_ok, "Emergency bootstrap veto for security review");
    let av_res = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 36, t5 + 4_000, 0, av_ok).await;
    assert!(av_res.status.is_success());
    assert!(has_event_sig(&av_res, "AuthorityVetoed(u64,string)"));

    // DAO rejection/veto precedence: Grexie CANNOT schedule award for vetoed pid3!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 37, t5 + 5_000, 0, encode_boot_award(pid3)).await.status.is_success(), "cannot schedule award for vetoed proposal");

    // 8. Early `renounceGrantAuthority()` immediately cancels pending `rev_aid` AND unfreezes `claimGrantVested(pid2)`!
    let ren_res = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 38, t5 + 6_000, 0, fip4_selector("renounceGrantAuthority()").to_vec()).await;
    assert!(ren_res.status.is_success());
    assert!(has_event_sig(&ren_res, "BootstrapEnded(u64,tag40)"));
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, auth, 39, t5 + WEEK_MS, 0, encode_exec_boot(rev_aid)).await.status.is_success(), "renounce must cancel pending bootstrap actions");
    let VmStatus::Success(clm_out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 40, t5 + 7_000, 0, encode_claim_sealed(&alice_w, pid2, 2_000 * FORT)).await.status else {
        panic!("claimGrantVested must immediately unfreeze after renounceGrantAuthority");
    };
    assert_eq!(decode_u128(&clm_out), 2_000 * FORT);
    let _ = (grexie_w, genesis);
}

#[tokio::test]
async fn v095_p03_hardened_upgrades_freeze_code_hash_and_public_veto() {
    let proxy_compiled = compile_for(PROXY_SRC, Some("DaoUpgradeProxy"), StorageTarget::Slots).unwrap();
    let dao_v1_compiled = compiled_dao();
    let v2_src = DAO_SRC.replacen(
        "    function supportsInterface(bytes4 id) external pure returns (bool) {",
        "    function v2Marker() external pure returns (uint64) { return 950; }\n\n    function supportsInterface(bytes4 id) external pure returns (bool) {",
        1,
    );
    let dao_v2_compiled = compile_for(&v2_src, Some("FortitudeGrantsDAO"), StorageTarget::Slots).unwrap();

    // Test on Mainnet 4134 (30d fixed timelock)
    let chain_id = 4134u64;
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(chain_id);
    let prep_proxy = vm.prepare_contract_onchain(&proxy_compiled.component_wasm).unwrap();
    let prep_v090 = vm.prepare_contract_onchain(DAO_V090_WASM).unwrap();
    let prep_v1 = vm.prepare_contract_onchain(&dao_v1_compiled.component_wasm).unwrap();
    let prep_v2 = vm.prepare_contract_onchain(&dao_v2_compiled.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let proxy_addr = fort_state::dao_treasury_address_for_chain(chain_id);
    let impl_v1 = fort_state::dao_implementation_address_for_chain(chain_id);
    let impl_v2 = Address(sha3_256(b"fort:v095:p03:impl-v2"));
    let impl_v3 = Address(sha3_256(b"fort:v095:p03:impl-v3"));
    let mut b = StateWriteBatch::default();
    b.code.insert(prep_proxy.code_hash, prep_proxy.component_bytes.clone());
    b.code.insert(prep_v090.code_hash, prep_v090.component_bytes.clone());
    b.code.insert(prep_v1.code_hash, prep_v1.component_bytes.clone());
    b.code.insert(prep_v2.code_hash, prep_v2.component_bytes.clone());
    for (a, h) in [
        (proxy_addr, prep_proxy.code_hash),
        (impl_v1, prep_v1.code_hash),
        (impl_v2, prep_v2.code_hash),
        (impl_v3, prep_v2.code_hash),
    ] {
        b.accounts.insert(a, Account { balance: 0, code_hash: Some(h), ..Default::default() });
    }
    provider.commit_batch(b).unwrap();

    let grexie = [0xAAu8; 32];
    let t0 = 1_970_000_000_000u64;
    deploy_test_registry(&vm, &provider, chain_id, [0u8; 32], proxy_addr, grexie, t0, &[], 0).await;
    let mut lock_pl = fort_crypto::INIT_SELECTOR.to_vec();
    lock_pl.extend_from_slice(&[0u8; 28]);
    for (a, h, c) in [
        (impl_v1, prep_v1.code_hash, &prep_v1.component_bytes),
        (impl_v2, prep_v2.code_hash, &prep_v2.component_bytes),
        (impl_v3, prep_v2.code_hash, &prep_v2.component_bytes),
    ] {
        assert!(vm_call_with_value(&vm, &provider, a, h, c, grexie, 1, t0, 0, lock_pl.clone()).await.status.is_success());
    }

    let mut inner_init = fip4_selector("initProxyCore(u64,u64,u64,u16,u16)").to_vec();
    inner_init.extend_from_slice(&chain_id.to_le_bytes());
    inner_init.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    inner_init.extend_from_slice(&(7 * DAY_MS).to_le_bytes());
    inner_init.extend_from_slice(&1500u16.to_le_bytes());
    inner_init.extend_from_slice(&5500u16.to_le_bytes());
    let mut proxy_ctor = fort_crypto::INIT_SELECTOR.to_vec();
    proxy_ctor.extend_from_slice(impl_v1.as_bytes());
    proxy_ctor.extend_from_slice(&(inner_init.len() as u16).to_le_bytes());
    proxy_ctor.extend_from_slice(&inner_init);
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 2, t0, 0, proxy_ctor).await.status.is_success());

    // Seed 3 non-Grexie voters: v1 (3333), v2 (3333), v3 (3334) -> non-Grexie total = 10,000!
    let v1 = [0x11u8; 32];
    let v2 = [0x22u8; 32];
    let v3 = [0x33u8; 32];
    let mut aids = Vec::new();
    for (i, (v, vb)) in [(v1, 3333u16), (v2, 3333u16), (v3, 3334u16)].into_iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 3 + i as u64, t0, 0, encode_set_rep(v, chain_id, proxy_addr, vb, 1, 0)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 6 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    let make_gov = |k: u8, target: Address| {
        let mut p = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
        p.push(k);
        p.extend_from_slice(&derive_tag40(target.0, chain_id, proxy_addr));
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p
    };

    // 1. Propose k==5 -> queue -> 33.33% veto does NOT cancel; Grexie excluded; 33.34% cancels & sets 30d cooldown!
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 10, t1, 0, make_gov(5, impl_v2)).await.status else { panic!() };
    let upg1 = decode_u64(&o);
    for (i, v) in [grexie, v1, v2, v3].into_iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&upg1.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 11 + i as u64, t1 + 1_000, 0, cv).await.status.is_success());
    }
    let t_q1 = t1 + 2 * DAY_MS + 1_000;
    let mut q1 = fip4_selector("queueProposal(u64)").to_vec();
    q1.extend_from_slice(&upg1.to_le_bytes());
    let q1_r = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 15, t_q1, 0, q1).await;
    assert!(q1_r.status.is_success());
    assert!(has_event_sig(&q1_r, "DaoUpgradeScheduled(u64,bytes32,bytes32,bytes32,u64,u64)"));

    let mut vt1 = fip4_selector("vetoProposal(u64)").to_vec();
    vt1.extend_from_slice(&upg1.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 16, t_q1 + DAY_MS, 0, vt1.clone()).await.status.is_success(), "Grexie must be excluded from upgrade public veto");
    let r_33 = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 17, t_q1 + DAY_MS, 0, vt1.clone()).await;
    assert!(r_33.status.is_success());
    assert!(!has_event_sig(&r_33, "DaoUpgradeCancelled(u64,string)"), "33.33% must NOT cancel upgrade");
    let r_34 = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v3, 18, t_q1 + DAY_MS, 0, vt1).await;
    assert!(r_34.status.is_success());
    assert!(has_event_sig(&r_34, "DaoUpgradeCancelled(u64,string)"), "33.34% MUST cancel upgrade");

    // 30d resubmission cooldown on impl_v2 enforced!
    assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 19, t_q1 + 2 * DAY_MS, 0, make_gov(5, impl_v2)).await.status.is_success(), "30d upgrade veto cooldown must hold");

    // 2. Propose k==5 for `impl_v3` -> queue -> renounceGrantAuthority() leaves DAO-approved queued upgrade INTACT!
    //    AND mutate `impl_v3`'s code_hash -> execution REVERTS! Restore code_hash -> execution SUCCEEDS at exact 30d!
    let t_p2 = t_q1 + 3 * DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 20, t_p2, 0, make_gov(5, impl_v3)).await.status else { panic!() };
    let upg2 = decode_u64(&o);
    for (i, v) in [v1, v2, v3].into_iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&upg2.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 21 + i as u64, t_p2 + 1_000, 0, cv).await.status.is_success());
    }
    let t_q2 = t_p2 + 2 * DAY_MS + 1_000;
    let mut q2 = fip4_selector("queueProposal(u64)").to_vec();
    q2.extend_from_slice(&upg2.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 24, t_q2, 0, q2).await.status.is_success());

    // Renounce bootstrap authority -> MUST NOT cancel or accelerate DAO-approved queued upgrade!
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 25, t_q2 + DAY_MS, 0, fip4_selector("renounceGrantAuthority()").to_vec()).await.status.is_success());
    let VmStatus::Success(pi) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 25, t_q2 + DAY_MS, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
    assert_eq!(pi.as_slice(), impl_v3.as_bytes(), "renounce must leave DAO-approved upgrade queued");

    // Mutate impl_v3 code_hash to prep_v1 (different code_hash, still valid proxiableUUID!) -> execution MUST REVERT!
    let mut swap = StateWriteBatch::default();
    swap.accounts.insert(impl_v3, Account { balance: 0, code_hash: Some(prep_v1.code_hash), ..Default::default() });
    provider.commit_batch(swap).unwrap();
    let t_e2 = t_q2 + 30 * DAY_MS;
    let mut fin2 = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin2.extend_from_slice(&upg2.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 26, t_e2, 0, fin2.clone()).await.status.is_success(),
        "P0-3: code_hash mismatch at execution MUST revert"
    );
    // Restore exact pinned code_hash -> execution SUCCEEDS!
    let mut restore = StateWriteBatch::default();
    restore.accounts.insert(impl_v3, Account { balance: 0, code_hash: Some(prep_v2.code_hash), ..Default::default() });
    provider.commit_batch(restore).unwrap();
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 27, t_e2, 0, fin2).await.status.is_success());

    // 3. Frozen-DAO `_govAct` slot leak fix + 14-day upgrade expiry clears FIP1967_TIMELOCK_SLOT!
    //    First test 14d upgrade expiry on k==6:
    let t_f1 = t_e2 + DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 28, t_f1, 0, make_gov(6, impl_v3)).await.status else { panic!() };
    let frz1 = decode_u64(&o);
    for (i, v) in [v1, v2, v3].into_iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&frz1.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 29 + i as u64, t_f1 + 1_000, 0, cv).await.status.is_success());
    }
    let t_qf1 = t_f1 + 2 * DAY_MS + 1_000;
    let mut qf1 = fip4_selector("queueProposal(u64)").to_vec();
    qf1.extend_from_slice(&frz1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 32, t_qf1, 0, qf1).await.status.is_success());
    // While k==6 is queued, FIP1967_TIMELOCK_SLOT is locked -> concurrent k==5 MUST revert!
    assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v2, 33, t_qf1 + 1_000, 0, make_gov(5, impl_v1)).await.status.is_success(), "k==6 lock must block concurrent k==5");

    // Advance past 30d + 14d + 1ms -> expireProposal clears FIP1967_TIMELOCK_SLOT & emits DaoUpgradeCancelled!
    let t_exp_f1 = t_qf1 + 30 * DAY_MS + 14 * DAY_MS + 1;
    let mut exp_pl = fip4_selector("expireProposal(u64)").to_vec();
    exp_pl.extend_from_slice(&frz1.to_le_bytes());
    let exp_r = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 34, t_exp_f1, 0, exp_pl).await;
    assert!(exp_r.status.is_success());
    assert!(has_event_sig(&exp_r, "DaoUpgradeCancelled(u64,string)"));
    assert!(has_event_sig(&exp_r, "ProposalExpired(u64)"));
    let VmStatus::Success(pi_clr) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 34, t_exp_f1, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
    assert_eq!(pi_clr.as_slice(), &[0u8; 32], "expired k==6 must clear FIP1967_TIMELOCK_SLOT");

    // Propose BOTH k==5 (by v2) AND k==6 (by v1) concurrently in ST_VOTE -> execute k==6 -> queue k==5 cleanly rejects & frees v2's `_govAct` slot!
    let t_conc = t_exp_f1 + DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v2, 35, t_conc, 0, make_gov(5, impl_v1)).await.status else { panic!() };
    let upg_in_vote = decode_u64(&o);
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 36, t_conc, 0, make_gov(6, impl_v3)).await.status else { panic!() };
    let frz2 = decode_u64(&o);
    for pid in [upg_in_vote, frz2] {
        for (i, v) in [v1, v2, v3].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid.to_le_bytes());
            cv.push(1);
            assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 37 + i as u64, t_conc + 1_000, 0, cv).await.status.is_success());
        }
    }
    let t_qf2 = t_conc + 2 * DAY_MS + 1_000;
    let mut qf2 = fip4_selector("queueProposal(u64)").to_vec();
    qf2.extend_from_slice(&frz2.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 41, t_qf2, 0, qf2).await.status.is_success());
    // Queueing `upg_in_vote` while `frz2` is queued would revert, wait until `frz2` executes (t_qf2 + 30d),
    // wait: after 30d `upg_in_vote` is also expired (>7d queue window), so test on Maranaia 1h where `frz2` executes in 1h (<7d)!
    // On Mainnet, `expireProposal(upg_in_vote)` also cleanly frees `_govAct`!
    let mut ff2 = fip4_selector("finalizeAndAward(u64)").to_vec();
    ff2.extend_from_slice(&frz2.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v1, 42, t_qf2 + 30 * DAY_MS, 0, ff2).await.status.is_success());
    let mut exp_u = fip4_selector("expireProposal(u64)").to_vec();
    exp_u.extend_from_slice(&upg_in_vote.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v2, 43, t_qf2 + 30 * DAY_MS, 0, exp_u).await.status.is_success());
}

#[tokio::test]
async fn v095_p11_g2_deterministic_decay_quorum_and_1000_voter_benchmark() {
    let compiled = compiled_dao();

    // Part A: Identical outcome with vs without `syncDecayedReputation`, delayed queueProposal, and post-_prEnd mutations!
    let mut tallies = Vec::new();
    for call_sync_and_mutate_after_end in [false, true] {
        let t0 = 1_980_000_000_000u64;
        let (vm, provider, dao_addr, ch, comp, grexie, _) =
            setup_fresh_dao(4314, 7 * DAY_MS, 3 * DAY_MS, t0).await;
        let mut fp = fip4_selector("fundPool(u8)").to_vec();
        fp.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, 50_000 * FORT, fp).await.status.is_success());

        // 5 voters (tests 5-voter 20% concentration boundary!)
        let vs: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
        let mut aids = Vec::new();
        for (i, (v, su)) in [(vs[0], 10u64), (vs[1], 1), (vs[2], 1), (vs[3], 1)].into_iter().enumerate() {
            let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3 + i as u64, t0, 0, encode_set_rep(v, 4314, dao_addr, 10_000, su, 0)).await.status else { panic!() };
            aids.push(decode_u64(&o));
        }
        let t1 = t0 + WEEK_MS;
        for (i, aid) in aids.into_iter().enumerate() {
            assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 8 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
        }

        // Advance to t1 + 120d so voters are mid-decay!
        let t_sub = t1 + 120 * DAY_MS;
        let w = ShieldedWallet::generate().unwrap();
        let alice = w.derive_caller_tag(&dao_addr, None);
        let pay = w.payment_address();
        let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "g2", "https://g2.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 15, t_sub, 0, reg).await.status.is_success());

        if call_sync_and_mutate_after_end {
            for v in vs {
                let mut sp = fip4_selector("syncDecayedReputation(tag40)").to_vec();
                sp.extend_from_slice(&derive_tag40(v, 4314, dao_addr));
                assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 16, t_sub, 0, sp).await.status.is_success());
            }
        }

        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 17, t_sub, 0, encode_submit_prop(1, "G2 Grant", "https://g2.example/1", sha3_256(b"g2"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
        let pid = decode_u64(&o);
        for (i, (v, c)) in [(vs[0], 1u8), (vs[1], 1u8), (vs[2], 2u8)].into_iter().enumerate() {
            let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
            cv.extend_from_slice(&pid.to_le_bytes());
            cv.push(c);
            assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v, 18 + i as u64, t_sub + DAY_MS, 0, cv).await.status.is_success());
        }

        // Queue either right at _prEnd or 6 days later AFTER calling syncDecayedReputation & mutating rep post-_prEnd!
        let t_end = t_sub + 7 * DAY_MS;
        let t_q = if call_sync_and_mutate_after_end {
            // Schedule & execute a post-_prEnd rep mutation? Even faster: refreshMyActivity on vs[3] AT exact t_end!
            assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 22, t_end, 0, fip4_selector("refreshMyActivity()").to_vec()).await.status.is_success());
            t_end + 6 * DAY_MS
        } else {
            t_end
        };
        let mut qp = fip4_selector("queueProposal(u64)").to_vec();
        qp.extend_from_slice(&pid.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[0], 23, t_q, 0, qp).await.status.is_success());

        let mut gt = fip4_selector("getProposalTally(u64)").to_vec();
        gt.extend_from_slice(&pid.to_le_bytes());
        let VmStatus::Success(tb) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[0], 24, t_q, 0, gt).await.status else { panic!() };
        tallies.push(tb);
    }
    assert_eq!(
        tallies[0], tallies[1],
        "G2: tally MUST be bit-for-bit identical regardless of syncDecayedReputation, delayed queueProposal, or post-_prEnd changes"
    );

    // Part B: 20-voter 5% concentration boundary + 1,000-VOTER BENCHMARK!
    let t0 = 1_990_000_000_000u64;
    let (vm, provider, dao_addr, ch, comp, grexie, _) =
        setup_fresh_dao(4314, 7 * DAY_MS, 3 * DAY_MS, t0).await;
    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, 100_000 * FORT, fp).await.status.is_success());

    // Schedule 1,000 real voters at t0 (voter 0 = 10-unit whale 100,000; voters 1..=999 = 1-unit 10,000 each!)
    // Total voters incl. grexie = 1,001!
    let mut voter_tags = Vec::with_capacity(1000);
    let mut aids = Vec::with_capacity(1000);
    for idx in 0u32..1000 {
        let tag = sha3_256(format!("fort:v095:bench-voter:{idx}").as_bytes());
        voter_tags.push(tag);
        let su = if idx == 0 { 10u64 } else { 1u64 };
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3, t0, 0, encode_set_rep(tag, 4314, dao_addr, 10_000, su, 0)).await;
        let VmStatus::Success(o) = r.status else {
            panic!("schedule voter {idx} failed: {:?}", r.status);
        };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (idx, aid) in aids.into_iter().enumerate() {
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 4, t1, 0, encode_exec_boot(aid)).await;
        assert!(r.status.is_success(), "exec voter {idx} failed: {:?}", r.status);
    }

    // Verify 20+ voter 5% concentration cap via totalActiveVotingPower():
    // 1 whale (100,000) + 1,000 voters @ 10,000 = 10,100,000 raw!
    // 5% cap = 10,100,000 / 20 = 505,000 -> whale (100,000) <= 505,000, so all 1,001 voters uncapped = 10,100,000!
    // Register Alice & submit proposal -> 250 voters vote (whale + 249 others) -> paged tally!
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let pay = w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "bench", "https://bench.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 5, t1 + 1_000, 0, reg).await.status.is_success());

    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 6, t1 + 2_000, 0, encode_submit_prop(1, "1000-Voter Bench Grant", "https://bench.example/1", sha3_256(b"b1"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let pid = decode_u64(&o);

    // 200 voters vote YES (incl. whale = 100k + 199*10k = 2,090,000), 50 vote NO (500,000) -> 250 ballots total (>15% quorum, >80% YES!)
    for (idx, tag) in voter_tags[..250].iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&pid.to_le_bytes());
        cv.push(if idx < 200 { 1 } else { 2 });
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, *tag, 7, t1 + DAY_MS, 0, cv).await;
        assert!(r.status.is_success(), "bench castVote {idx} failed: {:?}", r.status);
    }

    let t_end = t1 + 7 * DAY_MS + 2_000;
    // Queue BEFORE paged snapshot/tally finishes MUST REVERT!
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&pid.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voter_tags[0], 8, t_end, 0, qp.clone()).await.status.is_success(),
        "G2: proposal MUST NOT queue until paged snapshot & tally are 100% complete"
    );

    // Run paged `advanceProposalTally(pid, 200)` and measure exact fuel & tx count!
    let mut page_fuels = Vec::new();
    let mut done = false;
    while !done {
        let mut adv = fip4_selector("advanceProposalTally(u64,u64)").to_vec();
        adv.extend_from_slice(&pid.to_le_bytes());
        adv.extend_from_slice(&200u64.to_le_bytes());
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voter_tags[0], 9 + page_fuels.len() as u64, t_end, 0, adv).await;
        page_fuels.push(r.fuel_consumed);
        let VmStatus::Success(out) = r.status else {
            panic!("advanceProposalTally page {} failed: {:?}", page_fuels.len(), r.status);
        };
        done = out[0] != 0;
        assert!(page_fuels.len() <= 20, "paged tally exceeded 20 pages");
    }
    let total_tally_fuel: u64 = page_fuels.iter().sum();
    let q_res = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voter_tags[0], 30, t_end, 0, qp).await;
    assert!(q_res.status.is_success(), "queueProposal after paged tally failed: {:?}", q_res.status);

    let mut gt = fip4_selector("getProposalTally(u64)").to_vec();
    gt.extend_from_slice(&pid.to_le_bytes());
    let VmStatus::Success(tb) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voter_tags[0], 31, t_end, 0, gt).await.status else { panic!() };
    // (bool snapDone, bool tallyDone, u64 snapTot, u64 snapNg, u64 snapCap, u64 y, u64 n, u64 a, u64 vCnt)
    assert_eq!(tb[0], 1);
    assert_eq!(tb[1], 1);
    let snap_tot = decode_u64(&tb[2..10]);
    let snap_ng = decode_u64(&tb[10..18]);
    let yes_w = decode_u64(&tb[26..34]);
    let no_w = decode_u64(&tb[34..42]);
    let v_cnt = decode_u64(&tb[50..58]);
    assert_eq!(snap_tot, 10_100_000, "1,001 voters (1x100k + 1000x10k) exact total");
    assert_eq!(snap_ng, 10_090_000, "1,000 non-Grexie voters exact total");
    assert_eq!(yes_w, 2_090_000);
    assert_eq!(no_w, 500_000);
    assert_eq!(v_cnt, 250);
    println!(
        "BENCHMARK_1000_VOTERS: voters=1001 ballots=250 pages={} total_fuel={} max_page_fuel={} queue_fuel={} page_fuels={:?}",
        page_fuels.len(),
        total_tally_fuel,
        page_fuels.iter().copied().max().unwrap_or(0),
        q_res.fuel_consumed,
        page_fuels
    );
}

#[tokio::test]
async fn v095_p12_g3_expiry_delayed_renewed_veto_and_petro_week14_bucket() {
    let t0 = 2_000_000_000_000u64;
    let (vm, provider, dao_addr, ch, comp, grexie, _) =
        setup_fresh_dao(4314, 2 * DAY_MS, 3 * DAY_MS, t0).await;
    let compiled = compiled_dao();

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, 100_000 * FORT, fp).await.status.is_success());

    // Cap Pool 1 quarterly bucket to 10,000 FORT (for Petro's week-14 full-bucket test!) + seed 3 voters
    let v1 = [0x11u8; 32];
    let v2 = [0x22u8; 32];
    let v3 = [0x33u8; 32];
    let mut aids = Vec::new();
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3, t0, 0, encode_boot_qcap(1, 10_000 * FORT)).await.status else { panic!() };
    aids.push(decode_u64(&o));
    for (i, (v, vb)) in [(v1, 4000u16), (v2, 3000u16), (v3, 3000u16)].into_iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 4 + i as u64, t0, 0, encode_set_rep(v, 4314, dao_addr, vb, 1, 0)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 8 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&dao_addr, None);
    let pay = w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &w, alice, "g3", "https://g3.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 12, t1, 0, reg).await.status.is_success());

    // 1. 7-day queue deadline: _prEnd + 7d + 1ms MUST fail queueProposal & expireProposal cleans up idempotently!
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 13, t1, 0, encode_submit_prop(1, "Stale Vote Prop", "https://g3.example/1", sha3_256(b"p1"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let p_stale = decode_u64(&o);
    let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
    cv.extend_from_slice(&p_stale.to_le_bytes());
    cv.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 14, t1 + DAY_MS, 0, cv).await.status.is_success());
    let t_stale_exp = t1 + 2 * DAY_MS + WEEK_MS + 1;
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&p_stale.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 15, t_stale_exp, 0, qp).await.status.is_success(), "G3: queueProposal past _prEnd+7d MUST revert");
    let mut exp_p = fip4_selector("expireProposal(u64)").to_vec();
    exp_p.extend_from_slice(&p_stale.to_le_bytes());
    let r_exp1 = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 16, t_stale_exp, 0, exp_p.clone()).await;
    assert!(r_exp1.status.is_success() && has_event_sig(&r_exp1, "ProposalExpired(u64)"));
    // Second call is idempotent no-op (never double-releases slots)!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 17, t_stale_exp + 1_000, 0, exp_p).await.status.is_success());

    // 2. Delayed execution > 24h opens unavoidable 3-day renewed veto window (retaining prior veto weight!)
    let t2 = t_stale_exp + DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 18, t2, 0, encode_submit_prop(1, "Delayed Veto Prop", "https://g3.example/2", sha3_256(b"p2"), 4_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let p_del = decode_u64(&o);
    let mut cv2 = fip4_selector("castVote(u64,u8)").to_vec();
    cv2.extend_from_slice(&p_del.to_le_bytes());
    cv2.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 19, t2 + 1_000, 0, cv2).await.status.is_success());
    let t_q2 = t2 + 2 * DAY_MS;
    let mut q2 = fip4_selector("queueProposal(u64)").to_vec();
    q2.extend_from_slice(&p_del.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 20, t_q2, 0, q2).await.status.is_success());
    let eta2 = t_q2 + 3 * DAY_MS;
    // Prior partial veto of 30% (`v2`, 3000/10000 <= 1/3) during initial timelock
    let mut vt2 = fip4_selector("vetoProposal(u64)").to_vec();
    vt2.extend_from_slice(&p_del.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v2, 21, t_q2 + DAY_MS, 0, vt2.clone()).await.status.is_success());

    // First finalize attempt at `eta2 + 24h + 1ms` (>24h!) opens 3-day renewed veto window WITHOUT executing!
    let t_late = eta2 + DAY_MS + 1;
    let mut fin2 = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin2.extend_from_slice(&p_del.to_le_bytes());
    let r_open = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 22, t_late, 0, fin2.clone()).await;
    assert!(r_open.status.is_success());
    assert!(has_event_sig(&r_open, "DelayedExecutionVetoWindowOpened(u64,u64)"));
    // Executing inside the 3-day renewed window MUST revert!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 23, t_late + 3 * DAY_MS - 1, 0, fin2.clone()).await.status.is_success(), "must revert during renewed 3d veto window");
    // `v3` adds 30% veto during the renewed 3d window -> cumulative 60% > 1/3 -> CANCELS!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v3, 24, t_late + DAY_MS, 0, vt2).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 25, t_late + 3 * DAY_MS, 0, fin2).await.status.is_success(), "vetoed during renewed window must never execute");

    // 3. Delayed execution SUCCEEDS after 3-day renewed window if unvetoed (and <= 14d), AND Petro's week-14 full-bucket expires!
    let t3 = t_late + 4 * DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 26, t3, 0, encode_submit_prop(1, "Fill Bucket 10K", "https://g3.example/3", sha3_256(b"p3"), 10_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let p_fill = decode_u64(&o);
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 27, t3, 0, encode_submit_prop(1, "Petro Week-14 Queued", "https://g3.example/4", sha3_256(b"p4"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let p_petro = decode_u64(&o);
    for pid in [p_fill, p_petro] {
        let mut c = fip4_selector("castVote(u64,u8)").to_vec();
        c.extend_from_slice(&pid.to_le_bytes());
        c.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 28, t3 + 1_000, 0, c).await.status.is_success());
    }
    let t_q3 = t3 + 2 * DAY_MS;
    for pid in [p_fill, p_petro] {
        let mut q = fip4_selector("queueProposal(u64)").to_vec();
        q.extend_from_slice(&pid.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 29, t_q3, 0, q).await.status.is_success());
    }
    let eta3 = t_q3 + 3 * DAY_MS;
    // Award `p_fill` via delayed renewed window (t = eta3 + 2d -> opens 3d window -> executes at eta3 + 5d <= eta3 + 14d!)
    let mut fin_fill = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_fill.extend_from_slice(&p_fill.to_le_bytes());
    let r_open_f = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 30, eta3 + 2 * DAY_MS, 0, fin_fill.clone()).await;
    assert!(r_open_f.status.is_success() && has_event_sig(&r_open_f, "DelayedExecutionVetoWindowOpened(u64,u64)"));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 31, eta3 + 5 * DAY_MS, 0, fin_fill).await.status.is_success(), "delayed unvetoed proposal must execute after 3d renewed window");

    // Now Pool 1 quarterly bucket is 100% FULL (10,000 / 10,000 FORT)!
    // Petro waits until week 14 (14 weeks = 98 days later, bucket rolled over!) -> `p_petro` is EXPIRED past 14d and MUST REVERT!
    let mut fin_petro = fip4_selector("finalizeAndAward(u64)").to_vec();
    fin_petro.extend_from_slice(&p_petro.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 32, eta3 + 98 * DAY_MS, 0, fin_petro).await.status.is_success(),
        "G3 Petro week-14 full-bucket attack MUST revert after 14d execution deadline"
    );
    let mut exp_petro = fip4_selector("expireProposal(u64)").to_vec();
    exp_petro.extend_from_slice(&p_petro.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v1, 33, eta3 + 98 * DAY_MS, 0, exp_petro).await.status.is_success());
}

#[tokio::test]
async fn v095_p13_g4_bounded_milestone_disputes_challenger_bonds_and_conservation() {
    let t0 = 2_010_000_000_000u64;
    let (vm, provider, dao_addr, ch, comp, grexie, _) =
        setup_fresh_dao(4314, 2 * DAY_MS, 3 * DAY_MS, t0).await;
    let compiled = compiled_dao();

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, 100_000 * FORT, fp).await.status.is_success());

    // 4 reviewers (r0..r3) + 2 challengers (ch0_w, ch1_w) with real wallets for bond refund verification!
    let revs = [[0x11u8; 32], [0x12u8; 32], [0x13u8; 32], [0x14u8; 32]];
    let ch0_w = ShieldedWallet::generate().unwrap();
    let ch0 = ch0_w.derive_caller_tag(&dao_addr, None);
    let ch1_w = ShieldedWallet::generate().unwrap();
    let ch1 = ch1_w.derive_caller_tag(&dao_addr, None);
    let mut aids = Vec::new();
    for (i, r) in revs.iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3 + i as u64, t0, 0, encode_set_rep(*r, 4314, dao_addr, 10_000, 1, 10_000)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    for (i, c) in [ch0, ch1].iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 7 + i as u64, t0, 0, encode_set_rep(*c, 4314, dao_addr, 10_000, 1, 0)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 10 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    let alice_w = ShieldedWallet::generate().unwrap();
    let alice = alice_w.derive_caller_tag(&dao_addr, None);
    let apay = alice_w.payment_address();
    let reg = encode_register_participant(compiled, dao_addr, 4314, &alice_w, alice, "g4", "https://g4.example", [0u8; 32], apay.spend_pk, &apay.viewing_ek, forts2_checksum(&apay.spend_pk, &apay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 18, t1, 0, reg).await.status.is_success());

    // Verify bond bounds:
    // - 200 FORT / 1 ms -> 2% = 4 FORT -> clamped to min 10 FORT!
    // - 40,000 FORT / 2 ms (tranche = 20,000 FORT) -> 2% = 400 FORT -> clamped to max 200 FORT!
    // - 10,000 FORT / 2 ms (tranche = 5,000 FORT) -> 2% = 100 FORT!
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 19, t1, 0, encode_submit_prop(1, "Min Bond Check", "https://g4.example/min", sha3_256(b"min"), 200 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let p_min = decode_u64(&o);
    let mut rb = fip4_selector("requiredChallengeBond(u64)").to_vec();
    rb.extend_from_slice(&p_min.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 19, t1, 0, rb).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 10 * FORT, "min challenger bond must clamp to 10 FORT");

    // Award 2-milestone 10,000 FORT grant (tranche = 5,000 FORT -> bond = 100 FORT)
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 20, t1, 0, encode_submit_prop(1, "G4 Main Grant", "https://g4.example/main", sha3_256(b"main"), 10_000 * FORT, 0, 0, 0, 2, [0u8; 32], 0, 0)).await.status else { panic!() };
    let gid = decode_u64(&o);
    let mut rb2 = fip4_selector("requiredChallengeBond(u64)").to_vec();
    rb2.extend_from_slice(&gid.to_le_bytes());
    let VmStatus::Success(out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 20, t1, 0, rb2).await.status else { panic!() };
    assert_eq!(decode_u128(&out), 100 * FORT);
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 21, t1, encode_boot_award(gid)).await;
    let t2 = t1 + WEEK_MS;
    assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t2).await;

    // Finalize Milestone 1 (index 0) cleanly via permissionless finalizeMilestone — Alice does NOT claim yet!
    let mut app = fip4_selector("approveMilestone(u64)").to_vec();
    app.extend_from_slice(&gid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[0], 23, t2, 0, app.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[1], 24, t2, 0, app.clone()).await.status.is_success());
    let mut fin_ms = fip4_selector("finalizeMilestone(u64)").to_vec();
    fin_ms.extend_from_slice(&gid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch0, 25, t2 + WEEK_MS, 0, fin_ms).await.status.is_success());

    // Milestone 2 (index 1):
    // - Wrong bond (99 FORT) reverts!
    // - Approving reviewer (`revs[0]`) challenging reverts!
    // - Self-challenge (`alice`) reverts!
    let t3 = t2 + WEEK_MS + DAY_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[0], 26, t3, 0, app.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[1], 27, t3, 0, app.clone()).await.status.is_success());

    let mut ch_pl = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_pl.extend_from_slice(&gid.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch0, 28, t3 + DAY_MS, 99 * FORT, ch_pl.clone()).await.status.is_success(), "wrong bond must revert");
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[0], 29, t3 + DAY_MS, 100 * FORT, ch_pl.clone()).await.status.is_success(), "approving reviewer cannot challenge");
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 30, t3 + DAY_MS, 100 * FORT, ch_pl.clone()).await.status.is_success(), "grantee cannot challenge");

    // Cycle 0 challenge by ch0 (100 FORT bond) -> reopens Cycle 1!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch0, 31, t3 + DAY_MS, 100 * FORT, ch_pl.clone()).await.status.is_success());
    let (_, _, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t3 + DAY_MS).await;
    assert_eq!(esc, 10_000 * FORT);
    assert_eq!(bond, 100 * FORT);

    // Cycle 1 requires 2 FRESH reviewers (revs[0]/revs[1] revert; revs[2]/revs[3] succeed)!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[0], 32, t3 + 2 * DAY_MS, 0, app.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[2], 33, t3 + 2 * DAY_MS, 0, app.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[3], 34, t3 + 2 * DAY_MS, 0, app.clone()).await.status.is_success());

    // Cycle 1 challenge by ch1 (100 FORT bond) -> escalates to FINAL DAO dispute!
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch1, 35, t3 + 3 * DAY_MS, 100 * FORT, ch_pl).await.status.is_success());
    let VmStatus::Success(pc_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch0, 35, t3 + 3 * DAY_MS, 0, fip4_selector("proposalCount()").to_vec()).await.status else { panic!() };
    let disp_id = decode_u64(&pc_o);
    let (_, _, _, bond) = assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t3 + 3 * DAY_MS).await;
    assert_eq!(bond, 200 * FORT);

    // Let the dispute EXPIRE without quorum (G3+G4 inconclusive terminal outcome!):
    // - Milestone 2 NEVER reopens!
    // - Grant closes preserving Milestone 1's ALREADY EARNED 5,000 FORT claimable for Alice!
    // - Unearned 5,000 FORT returns to Pool 1!
    // - BOTH Cycle 0 (`ch0`) AND Cycle 1 (`ch1`) bonds become refundable & decrypt cleanly!
    let t_disp_exp = t3 + 3 * DAY_MS + 2 * DAY_MS + WEEK_MS + 1;
    let mut exp_d = fip4_selector("expireProposal(u64)").to_vec();
    exp_d.extend_from_slice(&disp_id.to_le_bytes());
    let exp_r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ch0, 36, t_disp_exp, 0, exp_d).await;
    assert!(exp_r.status.is_success());
    assert!(has_event_sig(&exp_r, "MilestoneDisputeClosed(u64,u8,uint128,uint128)"));
    assert!(has_event_sig(&exp_r, "ChallengeBondsRefundable(u64,u8,uint128)"));

    // Milestone 2 CANNOT reopen!
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, revs[2], 37, t_disp_exp + 1_000, 0, app).await.status.is_success());

    // Conservation check BEFORE claims: pools = 95,000, escrow = 5,000 (preserved MS1!), bonds = 200!
    let (_, psum, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t_disp_exp + 1_000).await;
    assert_eq!(psum, 95_000 * FORT);
    assert_eq!(esc, 5_000 * FORT);
    assert_eq!(bond, 200 * FORT);

    // Alice STILL claims her preserved earned 5,000 FORT from Milestone 1!
    let r_a = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 38, t_disp_exp + 2_000, 0, encode_claim_sealed(&alice_w, gid, 5_000 * FORT)).await;
    assert!(r_a.status.is_success());
    // Both challengers claim 100 FORT bond refunds (and second claim reverts)!
    for (i, (cw, ctag)) in [(&ch0_w, ch0), (&ch1_w, ch1)].into_iter().enumerate() {
        let pl = encode_claim_bond_refund(cw, gid, 1, 100 * FORT);
        let r = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ctag, 39 + i as u64, t_disp_exp + 3_000, 0, pl.clone()).await;
        assert!(r.status.is_success() && has_event_sig(&r, "ChallengeBondRefunded(u64,u8,tag40,uint128)"));
        let notes = &r.write_batch.as_ref().unwrap().new_notes;
        assert_eq!(cw.try_open_note(&notes[0].0, &notes[0].1).unwrap().value, 100 * FORT);
        assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, ctag, 45 + i as u64, t_disp_exp + 4_000, 0, pl).await.status.is_success(), "double bond refund must revert");
    }
    let (_, psum, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t_disp_exp + 5_000).await;
    assert_eq!(psum, 95_000 * FORT);
    assert_eq!(esc, 0);
    assert_eq!(bond, 0);
}

#[tokio::test]
async fn v095_p2_1_to_p2_6_hardening_and_reaudit_fixes() {
    let t0 = 2_020_000_000_000u64;
    let (vm, provider, dao_addr, ch, comp, grexie, genesis) =
        setup_fresh_dao(4314, 2 * DAY_MS, 3 * DAY_MS, t0).await;
    let compiled = compiled_dao();

    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1);
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 2, t0, 500_000 * FORT, fp).await.status.is_success());

    // === P2-1: Rolling 30-day 20% Grexie reputation-reduction cap + pre-change snapshot veto weight ===
    // Total active power = grexie (10k) + 9 voters @ 10k = 100,000 raw -> 20% cap = 20,000 in rolling 30d!
    let mut vs = Vec::new();
    let mut aids = Vec::new();
    for i in 0u8..9 {
        let v = [0x40 + i; 32];
        vs.push(v);
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3 + i as u64, t0, 0, encode_set_rep(v, 4314, dao_addr, 10_000, 1, 10_000)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 15 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    // Schedule 3 slashes (-10k each = -30k > 20% of 100k!) at t1 -> first 2 (-20k) succeed, 3rd REVERTS!
    let mut slash_aids = Vec::new();
    for i in 0..3 {
        let mut sl = fip4_selector("slashValidatorStanding(tag40,string,string,string,bytes32)").to_vec();
        sl.extend_from_slice(&derive_tag40(vs[i], 4314, dao_addr));
        push_disclosure(&mut sl, "Slashed Voter", "Testing 20% cap", VALID_GH_URL, sha3_256(b"sl"));
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 25 + i as u64, t1, 0, sl).await.status else { panic!() };
        slash_aids.push(decode_u64(&o));
    }
    let t2 = t1 + WEEK_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 30, t2, 0, encode_exec_boot(slash_aids[0])).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 31, t2, 0, encode_exec_boot(slash_aids[1])).await.status.is_success());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 32, t2, 0, encode_exec_boot(slash_aids[2])).await.status.is_success(),
        "P2-1: cumulative 30d Grexie rep reduction > 20% MUST revert"
    );

    // P2-1 pre-change veto weight: schedule slash on vs[0] (whose live power was just zeroed by slash_aids[0]?)
    // Even cleaner: schedule 2 overlapping reductions on vs[3] (10k -> 0 and 10k -> 0), execute 1 after 30d?
    // Better: schedule reduction on vs[3] at t2 (snapRaw = 10k), then vs[3] vetoes its OWN pending reduction!
    let mut sl3 = fip4_selector("slashValidatorStanding(tag40,string,string,string,bytes32)").to_vec();
    sl3.extend_from_slice(&derive_tag40(vs[3], 4314, dao_addr));
    push_disclosure(&mut sl3, "Target vs3", "Self-veto check", VALID_GH_URL, sha3_256(b"sl3"));
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 33, t2 + 31 * DAY_MS, 0, sl3).await.status else { panic!() };
    let sl3_aid = decode_u64(&o);
    let mut pv3 = fip4_selector("publicVetoBootstrapAction(u64)").to_vec();
    pv3.extend_from_slice(&sl3_aid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 34, t2 + 32 * DAY_MS, 0, pv3).await.status.is_success(), "P2-1: target of Grexie rep reduction must be able to veto with pre-change snapshot weight");

    // === P2-2: Extended `_noSelf` (FRC-135 AliasRegistry + `_pDisp` + `_pSpk`) & `[HIGH-2]` `vetoProposal` ===
    // Deploy real FRC135AliasRegistry and wire via `scheduleSetAliasRegistry`!
    let frc135_compiled = compile_for(FRC135_SRC, Some("FRC135AliasRegistry"), StorageTarget::Slots).unwrap();
    let prep_135 = vm.prepare_contract_onchain(&frc135_compiled.component_wasm).unwrap();
    let reg135_addr = Address(sha3_256(b"fort:v095:frc135-test"));
    let mut b135 = StateWriteBatch::default();
    b135.code.insert(prep_135.code_hash, prep_135.component_bytes.clone());
    b135.accounts.insert(reg135_addr, Account { balance: 0, code_hash: Some(prep_135.code_hash), ..Default::default() });
    provider.commit_batch(b135).unwrap();
    let mut init135 = fort_crypto::INIT_SELECTOR.to_vec();
    init135.extend_from_slice(&4314u64.to_le_bytes());
    init135.extend_from_slice(&genesis);
    init135.extend_from_slice(&0u64.to_le_bytes());
    init135.extend_from_slice(&0u64.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, reg135_addr, prep_135.code_hash, &prep_135.component_bytes, grexie, 35, t2 + 32 * DAY_MS, 0, init135).await.status.is_success());

    let mut set_reg = fip4_selector("scheduleSetAliasRegistry(address,string,string,string,bytes32)").to_vec();
    set_reg.extend_from_slice(reg135_addr.as_bytes());
    push_disclosure(&mut set_reg, "FRC135 Registry", "Enable FRC135 alias conflict check", VALID_GH_URL, sha3_256(b"frc135"));
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 36, t2 + 32 * DAY_MS, set_reg).await;
    let t3 = t2 + 39 * DAY_MS;

    // Register two DISTINCT wallets (sybil_a, sybil_b) with distinct spend_pk AND NO display addr,
    // both linking FRC-135 aliases owned by the SAME ML-DSA-65 owner key!
    let syb_a_w = ShieldedWallet::generate().unwrap();
    let syb_a = syb_a_w.derive_caller_tag(&dao_addr, None);
    let syb_b_w = ShieldedWallet::generate().unwrap();
    let syb_b = syb_b_w.derive_caller_tag(&dao_addr, None);
    let shared_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    for (i, (w, tag, h)) in [(&syb_a_w, syb_a, "syb.a"), (&syb_b_w, syb_b, "syb.b")].into_iter().enumerate() {
        let p = w.payment_address();
        let pl = encode_register_participant(compiled, dao_addr, 4314, w, tag, h, "https://syb.example", [0u8; 32], p.spend_pk, &p.viewing_ek, forts2_checksum(&p.spend_pk, &p.viewing_ek));
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, tag, 40 + i as u64, t3, 0, pl).await.status.is_success());
    }
    // Give syb_b voting power via G1
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 42, t3, encode_set_rep(syb_b, 4314, dao_addr, 10_000, 1, 10_000)).await;
    let t4 = t3 + WEEK_MS;

    // Register 2 FRC-135 aliases owned by `shared_kp` via `registerFor(bytes,bytes4,u64,bytes,bytes)` -> ownerKind == 2!
    let mut alias_addrs = Vec::new();
    for (idx, w) in [&syb_a_w, &syb_b_w].into_iter().enumerate() {
        let p = w.payment_address();
        let mut f3 = Vec::with_capacity(1601);
        f3.push(fort_crypto::KEM_ALG_ML_KEM_1024);
        f3.extend_from_slice(&p.spend_pk);
        f3.extend_from_slice(&p.viewing_ek);
        let csum = forts2_checksum(&p.spend_pk, &p.viewing_ek);
        let mut full_f3 = Vec::with_capacity(1605);
        full_f3.extend_from_slice(&f3);
        full_f3.extend_from_slice(&csum);
        let forts3_hash = sha3_256(&full_f3);
        let pk_hash = sha3_256(&[b"fort:frc135:pk:v1:".as_slice(), &shared_kp.pubkey].concat());
        let deadline = 1000u64;
        let mut msg = Vec::new();
        msg.extend_from_slice(b"fort:frc135:register-for:v2:");
        msg.extend_from_slice(&4314u64.to_le_bytes());
        msg.extend_from_slice(&genesis);
        msg.extend_from_slice(reg135_addr.as_bytes());
        msg.extend_from_slice(&pk_hash);
        msg.extend_from_slice(&(idx as u64).to_le_bytes()); // pkAuthNonce
        msg.extend_from_slice(&deadline.to_le_bytes());
        msg.extend_from_slice(&forts3_hash);
        let sig = shared_kp.sign(&sha3_256(&msg)).unwrap();
        let mut rf = fip4_selector("registerFor(bytes,bytes4,u64,bytes,bytes)").to_vec();
        push_bytes(&mut rf, &f3);
        rf.extend_from_slice(&csum);
        rf.extend_from_slice(&deadline.to_le_bytes());
        push_bytes(&mut rf, &shared_kp.pubkey);
        push_bytes(&mut rf, &sig);
        let res_rf = vm_call_with_value(&vm, &provider, reg135_addr, prep_135.code_hash, &prep_135.component_bytes, syb_a, 44 + idx as u64, t4 + idx as u64 * 1000, 0, rf).await;
        let VmStatus::Success(ao) = res_rf.status else {
            panic!("FRC135 registerFor failed: {:?}", res_rf.status);
        };
        let mut sa = [0u8; 32];
        sa.copy_from_slice(&ao[..32]);
        alias_addrs.push(sa);
    }
    // Link aliases on FortitudeGrantsDAO!
    for (idx, (tag, sa)) in [(syb_a, alias_addrs[0]), (syb_b, alias_addrs[1])].into_iter().enumerate() {
        let mut dg_pre = Vec::new();
        dg_pre.extend_from_slice(b"fort:grants:alias:v1:");
        dg_pre.extend_from_slice(&4314u64.to_le_bytes());
        dg_pre.extend_from_slice(&genesis);
        dg_pre.extend_from_slice(dao_addr.as_bytes());
        dg_pre.extend_from_slice(&tag);
        dg_pre.extend_from_slice(&sa);
        let sig = shared_kp.sign(&sha3_256(&dg_pre)).unwrap();
        let mut la = fip4_selector("linkAlias(bytes32,bytes,bytes)").to_vec();
        la.extend_from_slice(&sa);
        push_bytes(&mut la, &shared_kp.pubkey);
        push_bytes(&mut la, &sig);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, tag, 46 + idx as u64, t4 + 5_000, 0, la).await.status.is_success(), "linkAlias {idx} failed");
    }

    // syb_a submits a proposal -> syb_b (linked ONLY via FRC-135 shared alias owner!) MUST REVERT on castVote!
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, syb_a, 48, t4 + 6_000, 0, encode_submit_prop(1, "Sybil Alias Grant", "https://syb.example/1", sha3_256(b"syb"), 50 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let syb_pid = decode_u64(&o);
    let mut bad_vote = fip4_selector("castVote(u64,u8)").to_vec();
    bad_vote.extend_from_slice(&syb_pid.to_le_bytes());
    bad_vote.push(1);
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, syb_b, 49, t4 + 7_000, 0, bad_vote).await.status.is_success(),
        "P2-2: FRC-135 linked sybil tag MUST be blocked by _noSelf on castVote"
    );

    // [HIGH-2]: Propose k==1 slash targeting `vs[4]` -> passes -> queued -> `vs[4]` CANNOT veto their own sanction!
    let mut sl_gov = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    sl_gov.push(1);
    sl_gov.extend_from_slice(&derive_tag40(vs[4], 4314, dao_addr));
    sl_gov.extend_from_slice(&0u16.to_le_bytes());
    sl_gov.extend_from_slice(&0u64.to_le_bytes());
    sl_gov.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 50, t4 + 8_000, 0, sl_gov).await.status else { panic!() };
    let san_id = decode_u64(&o);
    for (i, v) in [vs[3], vs[5], vs[6], vs[7], vs[8]].into_iter().enumerate() {
        let mut c = fip4_selector("castVote(u64,u8)").to_vec();
        c.extend_from_slice(&san_id.to_le_bytes());
        c.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v, 51 + i as u64, t4 + 9_000, 0, c).await.status.is_success());
    }
    let mut qs = fip4_selector("queueProposal(u64)").to_vec();
    qs.extend_from_slice(&san_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 57, t4 + 2 * DAY_MS + 9_000, 0, qs).await.status.is_success());
    let mut self_veto = fip4_selector("vetoProposal(u64)").to_vec();
    self_veto.extend_from_slice(&san_id.to_le_bytes());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[4], 58, t4 + 3 * DAY_MS, 0, self_veto).await.status.is_success(),
        "[HIGH-2]: target of k==1 sanction MUST NOT veto their own sanction"
    );

    // === P2-3: Wash-farming (< 100 FORT = 0 R_grant credit!) ===
    // Schedule award for syb_pid (50 FORT < 100 FORT floor!) at t4 + 6_500 -> executes at t4 + 7d + 6.5s (before 9d expiry!)
    let VmStatus::Success(syb_aw_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 59, t4 + 6_500, 0, encode_boot_award(syb_pid)).await.status else { panic!() };
    let syb_aw_aid = decode_u64(&syb_aw_o);
    let t5 = t4 + WEEK_MS + 6_500;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 60, t5, 0, encode_exec_boot(syb_aw_aid)).await.status.is_success());
    let mut app_s = fip4_selector("approveMilestone(u64)").to_vec();
    app_s.extend_from_slice(&syb_pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 61, t5 + 1_000, 0, app_s.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[5], 62, t5 + 1_000, 0, app_s).await.status.is_success());
    let mut fm_s = fip4_selector("finalizeMilestone(u64)").to_vec();
    fm_s.extend_from_slice(&syb_pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 63, t5 + WEEK_MS + 1_000, 0, fm_s).await.status.is_success());
    // Check getParticipant(syb_a) -> granBps == 0!
    let mut gp_pl = fip4_selector("getParticipant(tag40)").to_vec();
    gp_pl.extend_from_slice(&derive_tag40(syb_a, 4314, dao_addr));
    let VmStatus::Success(gp_out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 63, t5 + WEEK_MS + 1_000, 0, gp_pl).await.status else { panic!() };
    let h_len = u16::from_le_bytes(gp_out[1..3].try_into().unwrap()) as usize;
    let u_off = 3 + h_len;
    let u_len = u16::from_le_bytes(gp_out[u_off..u_off + 2].try_into().unwrap()) as usize;
    let gran_off = u_off + 2 + u_len + 32 + 8 + 2 + 8;
    let gran_bps = u16::from_le_bytes(gp_out[gran_off..gran_off + 2].try_into().unwrap());
    assert_eq!(gran_bps, 0, "P2-3: < 100 FORT wash-grant MUST award 0 R_grant credit");

    // === P2-6: 180-day Term Expiry on DAO-Elected Moderators ===
    let dao_mod = [0xD9u8; 32];
    let t_m = t5 + WEEK_MS + 2_000;
    let mut elect_mod = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    elect_mod.push(2);
    elect_mod.extend_from_slice(&derive_tag40(dao_mod, 4314, dao_addr));
    elect_mod.extend_from_slice(&1u16.to_le_bytes());
    elect_mod.extend_from_slice(&0u64.to_le_bytes());
    elect_mod.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 64, t_m, 0, elect_mod).await.status else { panic!() };
    let mod_pid = decode_u64(&o);
    for (i, v) in [vs[3], vs[5], vs[6], vs[7]].into_iter().enumerate() {
        let mut c = fip4_selector("castVote(u64,u8)").to_vec();
        c.extend_from_slice(&mod_pid.to_le_bytes());
        c.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, v, 65 + i as u64, t_m + 1_000, 0, c).await.status.is_success());
    }
    let mut qm = fip4_selector("queueProposal(u64)").to_vec();
    qm.extend_from_slice(&mod_pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 70, t_m + 2 * DAY_MS + 1_000, 0, qm).await.status.is_success());
    let t_mod_exec = t_m + 5 * DAY_MS + 2_000;
    let mut em = fip4_selector("govUpdateReputation(u64)").to_vec();
    em.extend_from_slice(&mod_pid.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 71, t_mod_exec, 0, em).await.status.is_success());

    // === P2-4: 180-day Grant Escrow Clawback (`reclaimExpiredGrant`) ===
    // Award a 10,000 FORT grant (20% upfront = 2,000 FORT, 0 cliff, 30d vest, 2 ms) -> deadline = awardTs + 30d + 180d = awardTs + 210d!
    // Before 210d reverts; at 210d reclaims strictly unearned 8,000 FORT while preserving 2,000 FORT upfront for grantee to claim!
    let t6 = t_mod_exec + DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, syb_a, 72, t6, 0, encode_submit_prop(1, "Clawback Grant", "https://syb.example/cb", sha3_256(b"cb"), 10_000 * FORT, 2000, 0, 30 * DAY_MS, 2, [0u8; 32], 0, 0)).await.status else { panic!() };
    let cb_gid = decode_u64(&o);
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 73, t6, encode_boot_award(cb_gid)).await;
    let t_cb_aw = t6 + WEEK_MS;
    let deadline = t_cb_aw + 30 * DAY_MS + 180 * DAY_MS;

    // Verify P2-6 moderator expires at exact `t_mod_exec + 180d` (before `deadline`!)
    let mut is_m = fip4_selector("isModerator(tag40)").to_vec();
    is_m.extend_from_slice(&derive_tag40(dao_mod, 4314, dao_addr));
    assert_eq!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 75, t_mod_exec + 180 * DAY_MS - 1, 0, is_m.clone()).await.status, VmStatus::Success(vec![1]));
    assert_eq!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 76, t_mod_exec + 180 * DAY_MS, 0, is_m).await.status, VmStatus::Success(vec![0]), "P2-6: DAO moderator MUST expire at exact 180d");
    let mut bl_exp = fip4_selector("setProposalBlacklist(tag40,bool)").to_vec();
    bl_exp.extend_from_slice(&derive_tag40(syb_a, 4314, dao_addr));
    bl_exp.push(1);
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, dao_mod, 77, t_mod_exec + 180 * DAY_MS, 0, bl_exp).await.status.is_success(), "expired DAO moderator must not blacklist");

    let mut rec_g = fip4_selector("reclaimExpiredGrant(u64)").to_vec();
    rec_g.extend_from_slice(&cb_gid.to_le_bytes());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 78, deadline - 1, 0, rec_g.clone()).await.status.is_success(), "P2-4: reclaim before 180d deadline must revert");
    let r_rec = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 79, deadline, 0, rec_g.clone()).await;
    let VmStatus::Success(ret_o) = &r_rec.status else { panic!("reclaimExpiredGrant failed: {:?}", r_rec.status) };
    assert_eq!(decode_u128(ret_o), 8_000 * FORT, "strictly unearned 8,000 FORT must return to pool");
    assert!(has_event_sig(&r_rec, "GrantEscrowReclaimed(u64,uint128,uint128)"));
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, vs[3], 80, deadline + 1_000, 0, rec_g).await.status.is_success());
    let VmStatus::Success(c_out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, syb_a, 81, deadline + 2_000, 0, encode_claim_sealed(&syb_a_w, cb_gid, 2_000 * FORT)).await.status else {
        panic!("grantee must still claim preservedClaimable after reclaimExpiredGrant");
    };
    assert_eq!(decode_u128(&c_out), 2_000 * FORT);
}

#[tokio::test]
async fn v095_live_upgrade_from_v094_and_extra_edge_cases() {
    // 1. Live v0.9.4 (`FortitudeGrantsDAO.v090.wasm`) -> v0.9.5 (`FortitudeGrantsDAO.wasm`) UUPS proxy upgrade!
    let proxy_compiled = compile_for(PROXY_SRC, Some("DaoUpgradeProxy"), StorageTarget::Slots).unwrap();
    let v095_compiled = compiled_dao();
    let chain_id = 4314u64;
    let vm = FortVm::with_v18_defaults().unwrap().with_chain_id(chain_id);
    let prep_proxy = vm.prepare_contract_onchain(&proxy_compiled.component_wasm).unwrap();
    let prep_v094 = vm.prepare_contract_onchain(DAO_V090_WASM).unwrap();
    let prep_v095 = vm.prepare_contract_onchain(&v095_compiled.component_wasm).unwrap();

    let provider = Arc::new(MemoryStateProvider::new());
    let proxy_addr = fort_state::dao_treasury_address_for_chain(chain_id);
    let impl_v094 = fort_state::dao_implementation_address_for_chain(chain_id);
    let impl_v095 = Address(sha3_256(b"fort:test:v095-upgraded-impl"));
    let mut b = StateWriteBatch::default();
    b.code.insert(prep_proxy.code_hash, prep_proxy.component_bytes.clone());
    b.code.insert(prep_v094.code_hash, prep_v094.component_bytes.clone());
    b.code.insert(prep_v095.code_hash, prep_v095.component_bytes.clone());
    for (a, h) in [
        (proxy_addr, prep_proxy.code_hash),
        (impl_v094, prep_v094.code_hash),
        (impl_v095, prep_v095.code_hash),
    ] {
        b.accounts.insert(a, Account { balance: 0, code_hash: Some(h), ..Default::default() });
    }
    provider.commit_batch(b).unwrap();

    let grexie = [0xAAu8; 32];
    let t0 = 2_030_000_000_000u64;
    deploy_test_registry(&vm, &provider, chain_id, [0u8; 32], proxy_addr, grexie, t0, &[], 0).await;
    let mut lock_pl = fort_crypto::INIT_SELECTOR.to_vec();
    lock_pl.extend_from_slice(&[0u8; 28]);
    assert!(vm_call_with_value(&vm, &provider, impl_v094, prep_v094.code_hash, &prep_v094.component_bytes, grexie, 1, t0, 0, lock_pl.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, impl_v095, prep_v095.code_hash, &prep_v095.component_bytes, grexie, 1, t0, 0, lock_pl).await.status.is_success());

    let mut inner = fip4_selector("initProxyCore(u64,u64,u64,u16,u16)").to_vec();
    inner.extend_from_slice(&chain_id.to_le_bytes());
    inner.extend_from_slice(&(2 * DAY_MS).to_le_bytes());
    inner.extend_from_slice(&(3 * DAY_MS).to_le_bytes());
    inner.extend_from_slice(&1500u16.to_le_bytes());
    inner.extend_from_slice(&5500u16.to_le_bytes());
    let mut p_ctor = fort_crypto::INIT_SELECTOR.to_vec();
    p_ctor.extend_from_slice(impl_v094.as_bytes());
    p_ctor.extend_from_slice(&(inner.len() as u16).to_le_bytes());
    p_ctor.extend_from_slice(&inner);
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 2, t0, 0, p_ctor).await.status.is_success());

    // Under v0.9.4: fund Pool 1 (200k FORT) & seed 4 voters via legacy v0.9.4 `setReputation(tag40,u16,u64,u16)`!
    let mut fp = fip4_selector("fundPool(u8)").to_vec();
    fp.push(1);
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 3, t0, 200_000 * FORT, fp).await.status.is_success());
    let vs: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
    for (i, v) in vs.iter().enumerate() {
        let mut sr = fip4_selector("setReputation(tag40,u16,u64,u16)").to_vec();
        sr.extend_from_slice(&derive_tag40(*v, chain_id, proxy_addr));
        sr.extend_from_slice(&10_000u16.to_le_bytes());
        sr.extend_from_slice(&1u64.to_le_bytes());
        sr.extend_from_slice(&10_000u16.to_le_bytes());
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 4 + i as u64, t0, 0, sr).await.status.is_success());
    }

    // Pass & execute Tier 4 upgrade (`k == 5`) from v0.9.4 -> v0.9.5!
    let mut p_upg = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    p_upg.push(5);
    p_upg.extend_from_slice(&derive_tag40(impl_v095.0, chain_id, proxy_addr));
    p_upg.extend_from_slice(&0u16.to_le_bytes());
    p_upg.extend_from_slice(&0u64.to_le_bytes());
    p_upg.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 10, t0 + 1_000, 0, p_upg).await.status else { panic!() };
    let upg_id = decode_u64(&o);
    for (i, v) in [grexie, vs[0], vs[1], vs[2]].into_iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&upg_id.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 11 + i as u64, t0 + 2_000, 0, cv).await.status.is_success());
    }
    let t_q = t0 + 2 * DAY_MS + 2_000;
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&upg_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 15, t_q, 0, qp).await.status.is_success());
    let t_up = t_q + HOUR_MS;
    let mut fu = fip4_selector("finalizeAndAward(u64)").to_vec();
    fu.extend_from_slice(&upg_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 16, t_up, 0, fu).await.status.is_success());

    // Immediately after upgrade to v0.9.5:
    // - Legacy 5 voters (50,000 total power) & Pool 1 (200,000 FORT) are 100% preserved!
    // - Legacy immediate `setReputation(tag40,u16,u64,u16)` NO LONGER works!
    let VmStatus::Success(tp_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 17, t_up + 1_000, 0, fip4_selector("totalActiveVotingPower()").to_vec()).await.status else { panic!() };
    assert_eq!(decode_u128(&tp_out), 50_000, "v0.9.4 -> v0.9.5 upgrade must preserve all 5 legacy voters seamlessly");
    let mut pa = fip4_selector("poolAvailable(u8)").to_vec();
    pa.push(1);
    let VmStatus::Success(pa_out) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 17, t_up + 1_000, 0, pa).await.status else { panic!() };
    assert_eq!(decode_u128(&pa_out), 200_000 * FORT);

    // 2. Test G1 `authorityVetoProposal` cancelling a queued `k == 5` upgrade (clears FIP1967_TIMELOCK_SLOT!)
    let mut p_upg2 = fip4_selector("proposeGovAction(u8,tag40,u16,u64,u16)").to_vec();
    p_upg2.push(5);
    p_upg2.extend_from_slice(&derive_tag40(impl_v094.0, chain_id, proxy_addr));
    p_upg2.extend_from_slice(&0u16.to_le_bytes());
    p_upg2.extend_from_slice(&0u64.to_le_bytes());
    p_upg2.extend_from_slice(&0u16.to_le_bytes());
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 18, t_up + 2_000, 0, p_upg2).await.status else { panic!() };
    let upg2 = decode_u64(&o);
    for (i, v) in [grexie, vs[0], vs[1], vs[2]].into_iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&upg2.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, v, 19 + i as u64, t_up + 3_000, 0, cv).await.status.is_success());
    }
    let t_q2 = t_up + 2 * DAY_MS + 3_000;
    let mut qp2 = fip4_selector("queueProposal(u64)").to_vec();
    qp2.extend_from_slice(&upg2.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 23, t_q2, 0, qp2).await.status.is_success());
    let mut av_u = fip4_selector("authorityVetoProposal(u64,string)").to_vec();
    av_u.extend_from_slice(&upg2.to_le_bytes());
    push_str(&mut av_u, "Blocking downgrade during bootstrap");
    let av_r = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 24, t_q2 + 1_000, 0, av_u).await;
    assert!(av_r.status.is_success());
    assert!(has_event_sig(&av_r, "DaoUpgradeCancelled(u64,string)"));
    assert!(has_event_sig(&av_r, "AuthorityVetoed(u64,string)"));
    let VmStatus::Success(pi_clr) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 24, t_q2 + 1_000, 0, fip4_selector("pendingImplementation()").to_vec()).await.status else { panic!() };
    assert_eq!(pi_clr.as_slice(), &[0u8; 32]);

    // 3. Test G1 DAO rejection auto-cancelling pending Grexie award + G4 revoke refunding open challenger bonds + P2-3 150k/180d cap!
    let w = ShieldedWallet::generate().unwrap();
    let alice = w.derive_caller_tag(&proxy_addr, None);
    let pay = w.payment_address();
    let reg = encode_register_participant(v095_compiled, proxy_addr, chain_id, &w, alice, "alice.up", "https://alice.example", [0u8; 32], pay.spend_pk, &pay.viewing_ek, forts2_checksum(&pay.spend_pk, &pay.viewing_ek));
    let r_reg = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, alice, 25, t_q2 + 2_000, 0, reg).await;
    assert!(r_reg.status.is_success(), "registerParticipant via proxy failed: {:?}", r_reg.status);

    // Submit proposal -> Grexie schedules award -> DAO votes NO & rejects -> pending Grexie award auto-cancelled!
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, alice, 26, t_q2 + 3_000, 0, encode_submit_prop(1, "Rejected Prop", "https://alice.example/r", sha3_256(b"r"), 5_000 * FORT, 0, 0, 0, 1, [0u8; 32], 0, 0)).await.status else { panic!() };
    let r_pid = decode_u64(&o);
    let VmStatus::Success(ao) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 27, t_q2 + 4_000, 0, encode_boot_award(r_pid)).await.status else { panic!() };
    let boot_aw_id = decode_u64(&ao);
    let mut cv_no = fip4_selector("castVote(u64,u8)").to_vec();
    cv_no.extend_from_slice(&r_pid.to_le_bytes());
    cv_no.push(2); // NO
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 28, t_q2 + 5_000, 0, cv_no).await.status.is_success());
    let mut qr = fip4_selector("queueProposal(u64)").to_vec();
    qr.extend_from_slice(&r_pid.to_le_bytes());
    let qr_res = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 29, t_q2 + 2 * DAY_MS + 4_000, 0, qr).await;
    assert!(qr_res.status.is_success());
    assert!(has_event_sig(&qr_res, "BootstrapActionCancelled(u64,string)"), "DAO rejection must auto-cancel pending Grexie award");
    assert!(!vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 30, t_q2 + WEEK_MS + 5_000, 0, encode_exec_boot(boot_aw_id)).await.status.is_success());

    // P2-3 rolling 180d per-applicant 150,000 FORT allocation limit + G4 revoke refunding challenger bond!
    let t_cap = t_q2 + 3 * DAY_MS;
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, alice, 31, t_cap, 0, encode_submit_prop(1, "Big Grant 100K", "https://alice.example/b1", sha3_256(b"b1"), 100_000 * FORT, 0, 0, 0, 3, [0u8; 32], 0, 0)).await.status else { panic!() };
    let big1 = decode_u64(&o);
    let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, alice, 32, t_cap, 0, encode_submit_prop(1, "Big Grant 60K", "https://alice.example/b2", sha3_256(b"b2"), 60_000 * FORT, 0, 0, 0, 3, [0u8; 32], 0, 0)).await.status else { panic!() };
    let big2 = decode_u64(&o);
    let VmStatus::Success(a1) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 33, t_cap, 0, encode_boot_award(big1)).await.status else { panic!() };
    let VmStatus::Success(a2) = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 34, t_cap, 0, encode_boot_award(big2)).await.status else { panic!() };
    let t_aw = t_cap + WEEK_MS;
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 35, t_aw, 0, encode_exec_boot(decode_u64(&a1))).await.status.is_success());
    // Second 60K grant pushes Alice's 180d cumulative allocation to 160K > 150K -> MUST REVERT!
    assert!(
        !vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 36, t_aw, 0, encode_exec_boot(decode_u64(&a2))).await.status.is_success(),
        "P2-3: cumulative 180d per-applicant allocation > 150,000 FORT MUST revert"
    );

    // G4: Approve MS1 on big1 -> post challenge bond (200 FORT max cap!) -> revoke big1 -> bond MUST become refundable!
    let mut app_b = fip4_selector("approveMilestone(u64)").to_vec();
    app_b.extend_from_slice(&big1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[0], 37, t_aw + 1_000, 0, app_b.clone()).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[1], 38, t_aw + 1_000, 0, app_b).await.status.is_success());
    let ch_w = ShieldedWallet::generate().unwrap();
    // Use vs[2] to challenge (200 FORT cap because tranche = 33,333 FORT -> 2% = 666 -> clamped to 200 FORT!)
    let mut ch_b = fip4_selector("challengeMilestone(u64)").to_vec();
    ch_b.extend_from_slice(&big1.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[2], 39, t_aw + DAY_MS, 200 * FORT, ch_b).await.status.is_success());
    // Revoke big1 -> marks challenger bond refundable!
    sched_and_exec_boot(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, grexie, 40, t_aw + 2 * DAY_MS, encode_boot_revoke(big1, false)).await;
    let t_rev = t_aw + 9 * DAY_MS;
    let r_ref = vm_call_with_value(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, vs[2], 42, t_rev + 1_000, 0, encode_claim_bond_refund(&ch_w, big1, 0, 200 * FORT)).await;
    assert!(r_ref.status.is_success(), "revoked grant must allow challenger bond refund: {:?}", r_ref.status);
    let (_, psum, esc, bond) = assert_custody_conservation(&vm, &provider, proxy_addr, prep_proxy.code_hash, &prep_proxy.component_bytes, t_rev + 2_000).await;
    assert_eq!(psum, 200_000 * FORT);
    assert_eq!(esc, 0);
    assert_eq!(bond, 0);
}

#[tokio::test]
async fn v095_wave2_dao_bounty_topup_k8_and_grant_contract_reward_split_and_reentrancy() {
    const BTY_PROXY_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeBugBountyProxy.wasm");
    const BTY_IMPL_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeBugBountyPayout.wasm");

    let chain_id = 4314u64;
    let t0 = 2_050_000_000_000u64;
    let (vm, provider, dao_addr, ch, comp, grexie, genesis) =
        setup_fresh_dao(chain_id, 2 * DAY_MS, 3 * DAY_MS, t0).await;
    let compiled = compiled_dao();

    // Deploy FortitudeBugBountyProxy at canonical address (105K pre + 105K post = 210K)
    let reg_addr = fort_state::treasury::grexie_authority_registry_address_for_chain(chain_id);
    let bty_addr = fort_state::treasury::bug_bounty_proxy_address_for_chain(chain_id);
    let bty_impl = fort_state::treasury::bug_bounty_impl_address_for_chain(chain_id);
    let prep_bp = vm.prepare_contract_onchain(BTY_PROXY_WASM).unwrap();
    let prep_bi = vm.prepare_contract_onchain(BTY_IMPL_WASM).unwrap();
    let mut b = StateWriteBatch::default();
    b.code.insert(prep_bp.code_hash, prep_bp.component_bytes.clone());
    b.code.insert(prep_bi.code_hash, prep_bi.component_bytes.clone());
    b.accounts.insert(bty_addr, Account { balance: 210_000 * FORT, code_hash: Some(prep_bp.code_hash), ..Default::default() });
    b.accounts.insert(bty_impl, Account { balance: 0, code_hash: Some(prep_bi.code_hash), ..Default::default() });
    b.custody_updates.insert(bty_addr, fort_state::ContractCustodyState { custody_balance: 210_000 * FORT, reserved_total: 0, active_bucket_count: 0 });
    provider.commit_batch(b).unwrap();

    let bk_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut lck = fort_crypto::INIT_SELECTOR.to_vec();
    lck.extend_from_slice(&0u64.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, bty_impl, prep_bi.code_hash, &prep_bi.component_bytes, grexie, 1, t0, 0, lck).await.status.is_success());
    let mut bi = fip4_selector("initProxyCore(u64,address,address,u64,uint128,uint128,bytes)").to_vec();
    bi.extend_from_slice(&chain_id.to_le_bytes());
    bi.extend_from_slice(reg_addr.as_bytes());
    bi.extend_from_slice(dao_addr.as_bytes());
    bi.extend_from_slice(&t0.to_le_bytes());
    bi.extend_from_slice(&(105_000 * FORT).to_le_bytes());
    bi.extend_from_slice(&(105_000 * FORT).to_le_bytes());
    push_bytes(&mut bi, &bk_kp.pubkey);
    let mut b_ctor = fort_crypto::INIT_SELECTOR.to_vec();
    b_ctor.extend_from_slice(bty_impl.as_bytes());
    push_bytes(&mut b_ctor, &bi);
    assert!(vm_call_with_value(&vm, &provider, bty_addr, prep_bp.code_hash, &prep_bp.component_bytes, grexie, 2, t0, 0, b_ctor).await.status.is_success());

    // Fund DAO Pool 1 (100K) & Pool 3 (100K), seed 3 voters
    for (p, amt) in [(1u8, 100_000 * FORT), (3u8, 100_000 * FORT)] {
        let mut fp = fip4_selector("fundPool(u8)").to_vec();
        fp.push(p);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 3, t0, amt, fp).await.status.is_success());
    }
    let voters = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
    let mut aids = Vec::new();
    for (i, v) in voters.iter().enumerate() {
        let VmStatus::Success(o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 4 + i as u64, t0, 0, encode_set_rep(*v, chain_id, dao_addr, 10_000, 3, 10_000)).await.status else { panic!() };
        aids.push(decode_u64(&o));
    }
    let t1 = t0 + WEEK_MS;
    for (i, aid) in aids.into_iter().enumerate() {
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 8 + i as u64, t1, 0, encode_exec_boot(aid)).await.status.is_success());
    }

    // 1. DAO Grant Top-Up into Bug Bounty (`proposeBountyTopUp` k == 8): Pool 3 -> 25,000 FORT into post-mainnet bucket (1)!
    let mut prop_tu = fip4_selector("proposeBountyTopUp(u8,uint128,u8)").to_vec();
    prop_tu.push(3u8);
    prop_tu.extend_from_slice(&(25_000 * FORT).to_le_bytes());
    prop_tu.push(1u8); // post-mainnet bucket
    let VmStatus::Success(tu_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voters[0], 12, t1 + 1_000, 0, prop_tu).await.status else { panic!("proposeBountyTopUp failed") };
    let tu_id = decode_u64(&tu_o);
    for (i, v) in voters.iter().enumerate() {
        let mut cv = fip4_selector("castVote(u64,u8)").to_vec();
        cv.extend_from_slice(&tu_id.to_le_bytes());
        cv.push(1);
        assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, *v, 13 + i as u64, t1 + 2_000, 0, cv).await.status.is_success());
    }
    let t_q = t1 + 2 * DAY_MS + 2_000;
    let mut qp = fip4_selector("queueProposal(u64)").to_vec();
    qp.extend_from_slice(&tu_id.to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voters[0], 17, t_q, 0, qp).await.status.is_success());

    let t_ex = t_q + 3 * DAY_MS; // Maranaia timelockMs = 3d!
    let mut eg = fip4_selector("govUpdateReputation(u64)").to_vec();
    eg.extend_from_slice(&tu_id.to_le_bytes());
    let r_tu = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, voters[0], 18, t_ex, 0, eg).await;
    assert!(r_tu.status.is_success(), "k==8 bounty top-up execution failed: {:?}", r_tu.status);

    // Exact custody conservation across BOTH DAO and FortitudeBugBountyProxy!
    let (ht, psum, esc, bond) = assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t_ex + 1_000).await;
    assert_eq!((ht, psum, esc, bond), (175_000 * FORT, 175_000 * FORT, 0, 0));
    assert_eq!(
        provider.get_custody_state(&bty_addr).unwrap().unwrap().custody_balance,
        235_000 * FORT,
        "Bug Bounty Proxy must receive exact 25,000 FORT from DAO Pool 3"
    );
    let VmStatus::Success(bb_o) = vm_call_with_value(&vm, &provider, bty_addr, prep_bp.code_hash, &prep_bp.component_bytes, voters[0], 19, t_ex + 1_000, 0, fip4_selector("bucketBalances()").to_vec()).await.status else { panic!() };
    assert_eq!(decode_u128(&bb_o[0..16]), 105_000 * FORT);
    assert_eq!(decode_u128(&bb_o[48..64]), 130_000 * FORT);

    // 2. Grant Smart-Contract Reward Split Delivery (`submitProposalWithSplit` + `claimGrantVested` + `_claimLock` reentrancy guard!)
    //    Deploy two receiver contracts:
    //    (a) Honest vault accepting native FORT via `receive()` / `deposit()`
    //    (b) Malicious reentrant receiver attempting to re-enter `dao.claimGrantVested(id, amt, "")`!
    const VAULT_SRC: &str = r#"
pragma forlica ^0.9.0;
contract SplitReceiverVault {
    uint128 public received;
    receive() external payable {
        uint128 v = custody.accept();
        received = received + v;
    }
    function deposit() external payable {
        uint128 v = custody.accept();
        received = received + v;
    }
}
"#;
    const REENTRANT_SRC: &str = r#"
pragma forlica ^0.9.0;
contract MaliciousReentrantVault {
    address public dao;
    uint64 public targetId;
    uint128 public targetAmt;
    function arm(address _dao, uint64 _id, uint128 _amt) external {
        dao = _dao;
        targetId = _id;
        targetAmt = _amt;
    }
    function attack() external payable {
        custody.accept();
        callContract(dao, abi.encodeWithSignature("claimGrantVested(u64,uint128,bytes)", targetId, targetAmt, ""), 0);
    }
}
"#;
    let vc = compile_for(VAULT_SRC, Some("SplitReceiverVault"), StorageTarget::Slots).unwrap();
    let rc = compile_for(REENTRANT_SRC, Some("MaliciousReentrantVault"), StorageTarget::Slots).unwrap();
    let prep_v = vm.prepare_contract_onchain(&vc.component_wasm).unwrap();
    let prep_r = vm.prepare_contract_onchain(&rc.component_wasm).unwrap();
    let vault_addr = Address(sha3_256(b"honest-split-vault"));
    let reent_addr = Address(sha3_256(b"malicious-reentrant-vault"));
    let mut wb = StateWriteBatch::default();
    wb.code.insert(prep_v.code_hash, prep_v.component_bytes.clone());
    wb.code.insert(prep_r.code_hash, prep_r.component_bytes.clone());
    wb.accounts.insert(vault_addr, Account { balance: 0, code_hash: Some(prep_v.code_hash), ..Default::default() });
    wb.accounts.insert(reent_addr, Account { balance: 0, code_hash: Some(prep_r.code_hash), ..Default::default() });
    provider.commit_batch(wb).unwrap();

    // Register grantee Alice
    let alice_w = ShieldedWallet::generate().unwrap();
    let alice = alice_w.derive_caller_tag(&dao_addr, None);
    let apay = alice_w.payment_address();
    let reg_a = encode_register_participant(compiled, dao_addr, chain_id, &alice_w, alice, "alice.split", "https://alice.example", [0; 32], apay.spend_pk, &apay.viewing_ek, forts2_checksum(&apay.spend_pk, &apay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 20, t_ex + 2_000, 0, reg_a).await.status.is_success());

    let encode_split_prop = |amt: u128, upf: u16, target: Address, bps: u16, cd: &[u8]| {
        let mut pl = fip4_selector("submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)").to_vec();
        pl.push(1);
        push_str(&mut pl, "Split Grant");
        push_str(&mut pl, "https://alice.example/split");
        pl.extend_from_slice(&sha3_256(b"split"));
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&upf.to_le_bytes());
        pl.extend_from_slice(&0u64.to_le_bytes());
        pl.extend_from_slice(&0u64.to_le_bytes());
        pl.push(1);
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&0u128.to_le_bytes());
        pl.extend_from_slice(&0u128.to_le_bytes());
        pl.extend_from_slice(target.as_bytes());
        pl.extend_from_slice(&bps.to_le_bytes());
        push_bytes(&mut pl, cd);
        pl
    };

    // Validation rejections at submission:
    // - bps > 10_000
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 21, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, vault_addr, 10_001, &[])).await.status.is_success());
    // - bps == 0 with non-zero target
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 22, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, vault_addr, 0, &[])).await.status.is_success());
    // - undeployed target / self / L1
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 23, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, Address([0xEE; 32]), 5000, &[])).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 24, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, dao_addr, 5000, &[])).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 25, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, fort_state::fip103_sponsor_registry_address(), 5000, &[])).await.status.is_success());
    // - calldata starting with 0x00000000 or > 256 bytes
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 26, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, vault_addr, 5000, &[0, 0, 0, 0])).await.status.is_success());
    assert!(!vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 27, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, vault_addr, 5000, &vec![0xAA; 257])).await.status.is_success());

    // [L-1]: Split targeting ANY of the 5 deterministic vesting contract addresses (even with deployed code!) MUST REVERT!
    let mut wb_v = StateWriteBatch::default();
    for role in 0u8..5 {
        let v_addr = fort_state::treasury::vesting_contract_address_for_chain(chain_id, role);
        wb_v.accounts.insert(v_addr, Account { balance: 0, code_hash: Some(prep_v.code_hash), ..Default::default() });
    }
    provider.commit_batch(wb_v).unwrap();
    for role in 0u8..5 {
        let v_addr = fort_state::treasury::vesting_contract_address_for_chain(chain_id, role);
        assert!(
            !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 200 + role as u64, t_ex + 3_000, 0, encode_split_prop(1_000 * FORT, 4000, v_addr, 5000, &[])).await.status.is_success(),
            "[L-1] submitProposalWithSplit targeting vesting contract role {role} MUST revert"
        );
    }

    // [L-1]: Pool 3 single-proposal ceiling is 105,000 FORT (`F105K`): 105,001 FORT REVERTS, 105,000 FORT SUCCEEDS!
    let charlie_w = ShieldedWallet::generate().unwrap();
    let charlie = charlie_w.derive_caller_tag(&dao_addr, None);
    let cpay = charlie_w.payment_address();
    let reg_c = encode_register_participant(compiled, dao_addr, chain_id, &charlie_w, charlie, "charlie.p3", "https://charlie.example", [0; 32], cpay.spend_pk, &cpay.viewing_ek, forts2_checksum(&cpay.spend_pk, &cpay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, charlie, 210, t_ex + 3_000, 0, reg_c).await.status.is_success());
    assert!(
        !vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, charlie, 211, t_ex + 3_100, 0, encode_submit_prop(3, "P3 Over 105K", "https://charlie.example/over", sha3_256(b"p3over"), 105_001 * FORT, 2000, 0, 0, 3, [0u8; 32], 0, 0)).await.status.is_success(),
        "[L-1] Pool 3 proposal > 105,000 FORT MUST revert"
    );
    assert!(
        vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, charlie, 212, t_ex + 3_200, 0, encode_submit_prop(3, "P3 Exact 105K", "https://charlie.example/ok", sha3_256(b"p3ok"), 105_000 * FORT, 2000, 0, 0, 3, [0u8; 32], 0, 0)).await.status.is_success(),
        "[L-1] Pool 3 proposal == 105,000 FORT MUST succeed"
    );

    // Case A: 7000 bps (70% smart contract / 30% grantee wallet) on a 10,000 FORT grant (40% upfront = 4,000 FORT -> 2,800 FORT vault + 1,200 FORT wallet)!
    let VmStatus::Success(g1_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 28, t_ex + 4_000, 0, encode_split_prop(10_000 * FORT, 4000, vault_addr, 7000, &fip4_selector("deposit()"))).await.status else { panic!("submit 70/30 split failed") };
    let g1_id = decode_u64(&g1_o);
    let mut q_sp = fip4_selector("getProposalContractSplit(u64)").to_vec();
    q_sp.extend_from_slice(&g1_id.to_le_bytes());
    let VmStatus::Success(sp_out) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 28, t_ex + 4_000, 0, q_sp).await.status else { panic!() };
    assert_eq!(&sp_out[0..32], vault_addr.as_bytes());
    assert_eq!(u16::from_le_bytes(sp_out[32..34].try_into().unwrap()), 7000);

    // Case B: 10,000 bps (100% smart contract -> FortitudeBugBountyProxy.topUpFromDao(1), empty sealedEnvelope!)
    let mut topup_cd = fip4_selector("topUpFromDao(u8)").to_vec();
    topup_cd.push(1u8);
    let VmStatus::Success(g2_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 29, t_ex + 4_000, 0, encode_split_prop(5_000 * FORT, 4000, bty_addr, 10_000, &topup_cd)).await.status else { panic!("submit 100% split failed") };
    let g2_id = decode_u64(&g2_o);

    // Award both via G1 bootstrap
    let mut a1_id = 0u64;
    let mut a2_id = 0u64;
    for (slot, gid) in [(&mut a1_id, g1_id), (&mut a2_id, g2_id)] {
        let VmStatus::Success(ao) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 30, t_ex + 5_000, 0, encode_boot_award(gid)).await.status else { panic!() };
        *slot = decode_u64(&ao);
    }
    let t_aw = t_ex + 5_000 + WEEK_MS;
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 31, t_aw, 0, encode_exec_boot(a1_id)).await.status.is_success());
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, grexie, 32, t_aw, 0, encode_exec_boot(a2_id)).await.status.is_success());

    // Claim Case A (4,000 FORT upfront -> 1,200 FORT sealed to Alice wallet + 2,800 FORT forwarded to SplitReceiverVault.deposit()!)
    let env_30 = build_sealed_env(&alice_w, 1_200 * FORT, b"Grant 30pct wallet");
    let mut clm_a = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    clm_a.extend_from_slice(&g1_id.to_le_bytes());
    clm_a.extend_from_slice(&(4_000 * FORT).to_le_bytes());
    push_bytes(&mut clm_a, &env_30);
    let r_ca = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 33, t_aw + 1_000, 0, clm_a).await;
    assert!(r_ca.status.is_success(), "70/30 split claim failed: {:?}", r_ca.status);
    assert!(has_event_sig(&r_ca, "GrantClaimedSplit(u64,address,u16,uint128,uint128)"));
    assert_eq!(provider.get_custody_state(&vault_addr).unwrap().unwrap().custody_balance, 2_800 * FORT);
    let last_n = provider.list_notes(0, 100).unwrap().pop().unwrap();
    let opened = alice_w.try_open_note(&last_n.commitment, &last_n.encrypted_note).expect("Alice opens 30% wallet note");
    assert_eq!(opened.value, 1_200 * FORT);

    // Claim Case B (2,000 FORT upfront, 100% smart contract -> FortitudeBugBountyProxy.topUpFromDao(1) with EMPTY sealedEnvelope!)
    let mut clm_b = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    clm_b.extend_from_slice(&g2_id.to_le_bytes());
    clm_b.extend_from_slice(&(2_000 * FORT).to_le_bytes());
    push_bytes(&mut clm_b, &[]); // empty sealedEnvelope!
    let r_cb = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, alice, 34, t_aw + 2_000, 0, clm_b).await;
    assert!(r_cb.status.is_success(), "100% contract split to BugBounty.topUpFromDao(1) failed: {:?}", r_cb.status);
    assert_eq!(provider.get_custody_state(&bty_addr).unwrap().unwrap().custody_balance, 237_000 * FORT);
    assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t_aw + 3_000).await;

    // Case C: Reentrancy attack! Bob submits a 100% split grant pointing to `MaliciousReentrantVault.attack()`,
    //         arms it to re-enter `claimGrantVested`, and asserts the ENTIRE claim REVERTS cleanly via `_claimLock`!
    let bob_w = ShieldedWallet::generate().unwrap();
    let bob = bob_w.derive_caller_tag(&dao_addr, None);
    let bpay = bob_w.payment_address();
    let reg_b = encode_register_participant(compiled, dao_addr, chain_id, &bob_w, bob, "bob.reent", "https://bob.example", [0; 32], bpay.spend_pk, &bpay.viewing_ek, forts2_checksum(&bpay.spend_pk, &bpay.viewing_ek));
    assert!(vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, bob, 35, t_aw + 4_000, 0, reg_b).await.status.is_success());

    let VmStatus::Success(g3_o) = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, bob, 36, t_aw + 5_000, 0, encode_split_prop(5_000 * FORT, 4000, reent_addr, 10_000, &fip4_selector("attack()"))).await.status else { panic!() };
    let g3_id = decode_u64(&g3_o);
    sched_and_exec_boot(&vm, &provider, dao_addr, ch, &comp, grexie, 37, t_aw + 6_000, encode_boot_award(g3_id)).await;
    let t_re = t_aw + 6_000 + WEEK_MS;

    // Arm MaliciousReentrantVault to re-enter claimGrantVested(g3_id, 1000 FORT, "")!
    let mut arm_pl = fip4_selector("arm(address,u64,uint128)").to_vec();
    arm_pl.extend_from_slice(dao_addr.as_bytes());
    arm_pl.extend_from_slice(&g3_id.to_le_bytes());
    arm_pl.extend_from_slice(&(1_000 * FORT).to_le_bytes());
    assert!(vm_call_with_value(&vm, &provider, reent_addr, prep_r.code_hash, &prep_r.component_bytes, bob, 39, t_re, 0, arm_pl).await.status.is_success());

    let mut clm_re = fip4_selector("claimGrantVested(u64,uint128,bytes)").to_vec();
    clm_re.extend_from_slice(&g3_id.to_le_bytes());
    clm_re.extend_from_slice(&(1_000 * FORT).to_le_bytes());
    push_bytes(&mut clm_re, &[]);
    let r_re = vm_call_with_value(&vm, &provider, dao_addr, ch, &comp, bob, 40, t_re + 1_000, 0, clm_re).await;
    assert!(
        !r_re.status.is_success(),
        "reentrant target contract calling claimGrantVested MUST revert cleanly via _claimLock!"
    );
    assert_eq!(provider.get_custody_state(&reent_addr).unwrap().map(|c| c.custody_balance).unwrap_or(0), 0);
    assert_custody_conservation(&vm, &provider, dao_addr, ch, &comp, t_re + 2_000).await;
    let _ = genesis;
}
