use crate::host_mock::{call_contract, reset_chain, set_height, sha3, state_snapshot, MockKp};
use crate::{
    SEL_CLAIM_INSOLVENCY_PRO_RATA, SEL_CREATE_VAULT, SEL_FINALIZE_WITHDRAW, SEL_INIT,
    SEL_OPEN_BUCKET, SEL_REGISTER_KEY, SEL_REQUEST_WITHDRAW, SEL_SETTLE_BATCH_TIER1,
    SEL_SETTLE_CHECKPOINT_TIER2, SEL_SLASH_EQUIVOCATION, SEL_SUBMIT_COMPLETION_CLAIM,
    SEL_VETO_TICKET,
};

const CHAIN_ID: u64 = 4314;

fn genesis() -> [u8; 32] {
    sha3(&[b"fort:genesis:v1:".as_slice(), &CHAIN_ID.to_le_bytes()].concat())
}

fn caddr() -> [u8; 32] {
    [0x34u8; 32]
}

fn hdom(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha3(&buf)
}

fn push_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn dummy_env() -> Vec<u8> {
    let mut env = Vec::new();
    env.extend_from_slice(&[0x55u8; 32]); // spend_pk
    env.extend_from_slice(&[0x66u8; 32]); // blinding
    push_prefixed(&mut env, &[0x77u8; 64]); // kem_ct
    push_prefixed(&mut env, &[0x88u8; 64]); // aead_ct
    env
}

fn register_key(kp: &MockKp) -> [u8; 32] {
    let mut pl = SEL_REGISTER_KEY.to_vec();
    push_prefixed(&mut pl, &kp.pubkey);
    let out = call_contract(pl, None).expect("registerKey");
    out.try_into().unwrap()
}

fn init_contract() {
    reset_chain();
    assert_eq!(call_contract(SEL_INIT.to_vec(), None).unwrap(), vec![1]);
}

#[allow(clippy::too_many_arguments)]
fn make_ticket_preimage(
    class: u8,
    src: &[u8; 32],
    epoch: u64,
    seq: u64,
    payer: &[u8; 32],
    ben: &[u8; 32],
    veto_pk: &[u8; 32],
    gross: u128,
    deadline: u64,
    sat: u64,
    relay: u64,
    fin: u64,
    vmode: u8,
    sbps: u16,
    tpol: u8,
) -> (Vec<u8>, [u8; 32]) {
    let gen = genesis();
    let ca = caddr();
    let mut pre = Vec::with_capacity(286);
    pre.extend_from_slice(&CHAIN_ID.to_le_bytes());
    pre.extend_from_slice(&gen);
    pre.extend_from_slice(&ca);
    pre.push(class);
    pre.extend_from_slice(src);
    pre.extend_from_slice(&epoch.to_le_bytes());
    pre.extend_from_slice(&seq.to_le_bytes());
    pre.extend_from_slice(payer);
    pre.extend_from_slice(ben);
    pre.extend_from_slice(veto_pk);
    pre.extend_from_slice(&gross.to_le_bytes());
    pre.extend_from_slice(&0u128.to_le_bytes()); // routing_fee
    pre.extend_from_slice(&deadline.to_le_bytes());
    pre.extend_from_slice(&sat.to_le_bytes());
    pre.extend_from_slice(&relay.to_le_bytes());
    pre.extend_from_slice(&fin.to_le_bytes());
    pre.push(vmode);
    pre.extend_from_slice(&sbps.to_le_bytes());
    pre.push(tpol);
    pre.push(0); // routing_fee_on_veto
    assert_eq!(pre.len(), 286);
    let tid = hdom(b"fort:frc134:ticket:v1:", &[&pre]);
    (pre, tid)
}

fn make_held_ticket(pre: &[u8], tid: &[u8; 32], cum: u128, payer_kp: &MockKp) -> Vec<u8> {
    let sig_d = hdom(b"fort:frc134:sig:ticket:v1:", &[tid, &cum.to_le_bytes()]);
    let psig = payer_kp.sign(&sig_d);
    let mut held = Vec::with_capacity(286 + 16 + psig.len());
    held.extend_from_slice(pre);
    held.extend_from_slice(&cum.to_le_bytes());
    held.extend_from_slice(&psig);
    held
}

fn open_bucket_signed(
    bid: &[u8; 32],
    owner_kp: &MockKp,
    ben_kp: &MockKp,
    amt: u128,
    exp: u64,
    grace: u64,
) -> Result<Vec<u8>, String> {
    let opk_h = owner_kp.pk_hash();
    let bpk_h = ben_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();
    let d = hdom(
        b"fort:frc134:sig:open-bucket:v1:",
        &[
            &CHAIN_ID.to_le_bytes(),
            &gen,
            &ca,
            bid,
            &opk_h,
            &bpk_h,
            &amt.to_le_bytes(),
            &exp.to_le_bytes(),
            &grace.to_le_bytes(),
        ],
    );
    let pop = owner_kp.sign(&d);
    let mut pl = SEL_OPEN_BUCKET.to_vec();
    pl.extend_from_slice(bid);
    pl.extend_from_slice(&opk_h);
    pl.extend_from_slice(&bpk_h);
    pl.extend_from_slice(&amt.to_le_bytes());
    pl.extend_from_slice(&exp.to_le_bytes());
    pl.extend_from_slice(&grace.to_le_bytes());
    push_prefixed(&mut pl, &pop);
    call_contract(pl, Some(amt))
}

fn create_vault_signed(
    vid: &[u8; 32],
    owner_kp: &MockKp,
    ticket_kp: &MockKp,
    delay: u64,
    bond: u128,
    deposit: u128,
) -> Result<Vec<u8>, String> {
    let opk_h = owner_kp.pk_hash();
    let tpk_h = ticket_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();
    let d = hdom(
        b"fort:frc134:sig:create-vault:v1:",
        &[
            &CHAIN_ID.to_le_bytes(),
            &gen,
            &ca,
            vid,
            &opk_h,
            &tpk_h,
            &delay.to_le_bytes(),
            &bond.to_le_bytes(),
        ],
    );
    let pop = owner_kp.sign(&d);
    let mut pl = SEL_CREATE_VAULT.to_vec();
    pl.extend_from_slice(vid);
    pl.extend_from_slice(&opk_h);
    pl.extend_from_slice(&tpk_h);
    pl.extend_from_slice(&delay.to_le_bytes());
    pl.extend_from_slice(&bond.to_le_bytes());
    push_prefixed(&mut pl, &pop);
    call_contract(pl, Some(deposit))
}

#[test]
fn frc001_veto_rejects_synthetic_forged_tickets_on_bucket_and_vault() {
    init_contract();
    let owner_kp = MockKp::from_seed([0xA1u8; 32]);
    let prov_kp = MockKp::from_seed([0xB2u8; 32]);
    let consumer_kp = MockKp::from_seed([0xC3u8; 32]);
    let attacker_kp = MockKp::from_seed([0xD4u8; 32]);
    let owner_h = register_key(&owner_kp);
    let prov_h = register_key(&prov_kp);
    let atk_h = register_key(&attacker_kp);

    // 1. Fund ReservedBucket & ConsumerVault
    let bid = sha3(b"bucket-frc001");
    open_bucket_signed(&bid, &owner_kp, &prov_kp, 100, 300, 10).unwrap();

    let vid = sha3(b"vault-frc001");
    create_vault_signed(&vid, &owner_kp, &owner_kp, 50, 20, 100).unwrap();

    // 2. Attacker crafts synthetic ticket targeting victim bucket with Burn mode (vmode = 0)
    //    and attacker's own cpk_A as veto_pk, self-signed with attacker_kp as payer!
    let (syn_b_pre, syn_b_tid) = make_ticket_preimage(
        3,
        &bid,
        1,
        1,
        &atk_h, // wrong payer!
        &prov_h,
        &atk_h,
        100,
        250,
        10,
        0,
        5,
        0, // Burn
        0,
        0,
    );
    let syn_b_held = make_held_ticket(&syn_b_pre, &syn_b_tid, 100, &attacker_kp);
    let gen = genesis();
    let ca = caddr();
    let veto_b_d = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &syn_b_tid, &bid, &[0u8; 32]],
    );
    let mut veto_b = SEL_VETO_TICKET.to_vec();
    veto_b.extend_from_slice(&syn_b_tid);
    push_prefixed(&mut veto_b, &attacker_kp.pubkey);
    push_prefixed(&mut veto_b, &attacker_kp.sign(&veto_b_d));
    veto_b.extend_from_slice(&bid);
    veto_b.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut veto_b, &syn_b_held);
    assert!(
        call_contract(veto_b, None).is_err(),
        "synthetic ticket with mismatched payer targeting ReservedBucket MUST revert"
    );

    // Also try targeting victim bucket using victim's owner_h in preimage, but attacker's signature!
    let (forged_b_pre, forged_b_tid) = make_ticket_preimage(
        3,
        &bid,
        1,
        1,
        &owner_h,
        &prov_h,
        &atk_h,
        100,
        250,
        10,
        0,
        5,
        0,
        0,
        0,
    );
    let forged_b_held = make_held_ticket(&forged_b_pre, &forged_b_tid, 100, &attacker_kp);
    let forged_b_d = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &forged_b_tid, &bid, &[0u8; 32]],
    );
    let mut veto_b2 = SEL_VETO_TICKET.to_vec();
    veto_b2.extend_from_slice(&forged_b_tid);
    push_prefixed(&mut veto_b2, &attacker_kp.pubkey);
    push_prefixed(&mut veto_b2, &attacker_kp.sign(&forged_b_d));
    veto_b2.extend_from_slice(&bid);
    veto_b2.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut veto_b2, &forged_b_held);
    assert!(
        call_contract(veto_b2, None).is_err(),
        "forged payer_sig targeting ReservedBucket MUST revert"
    );

    // Also try targeting ConsumerVault with forged payer_sig!
    let (forged_v_pre, forged_v_tid) = make_ticket_preimage(
        1,
        &vid,
        1,
        1,
        &owner_h,
        &prov_h,
        &atk_h,
        100,
        250,
        10,
        0,
        5,
        0,
        0,
        0,
    );
    let forged_v_held = make_held_ticket(&forged_v_pre, &forged_v_tid, 100, &attacker_kp);
    let forged_v_d = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &forged_v_tid, &vid, &[0u8; 32]],
    );
    let mut veto_v = SEL_VETO_TICKET.to_vec();
    veto_v.extend_from_slice(&forged_v_tid);
    push_prefixed(&mut veto_v, &attacker_kp.pubkey);
    push_prefixed(&mut veto_v, &attacker_kp.sign(&forged_v_d));
    veto_v.extend_from_slice(&vid);
    veto_v.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut veto_v, &forged_v_held);
    assert!(
        call_contract(veto_v, None).is_err(),
        "forged payer_sig targeting ConsumerVault MUST revert"
    );

    // Verify 0 FORT burned!
    assert_eq!(state_snapshot().custody_burned, 0);

    // Real consumer veto with real owner-signed HeldTicket succeeds!
    let cons_h = consumer_kp.pk_hash();
    let (real_pre, real_tid) = make_ticket_preimage(
        3,
        &bid,
        1,
        2,
        &owner_h,
        &prov_h,
        &cons_h,
        40,
        250,
        10,
        0,
        5,
        0,
        0,
        0,
    );
    let real_held = make_held_ticket(&real_pre, &real_tid, 40, &owner_kp);
    let real_vd = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &real_tid, &bid, &[0u8; 32]],
    );
    let mut real_veto = SEL_VETO_TICKET.to_vec();
    real_veto.extend_from_slice(&real_tid);
    push_prefixed(&mut real_veto, &consumer_kp.pubkey);
    push_prefixed(&mut real_veto, &consumer_kp.sign(&real_vd));
    real_veto.extend_from_slice(&bid);
    real_veto.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut real_veto, &real_held);
    assert_eq!(call_contract(real_veto, None).unwrap(), vec![1]);
    assert_eq!(state_snapshot().custody_burned, 40);
}

#[test]
fn frc002_request_withdraw_does_not_bypass_equivocation_slashing() {
    init_contract();
    let owner_kp = MockKp::from_seed([0xA1u8; 32]);
    let prov_kp = MockKp::from_seed([0xB2u8; 32]);
    let cons_kp = MockKp::from_seed([0xC3u8; 32]);
    let owner_h = register_key(&owner_kp);
    let prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();

    let vid = sha3(b"vault-frc002");
    let delay = 1000u64;
    let bond = 30u128;
    create_vault_signed(&vid, &owner_kp, &owner_kp, delay, bond, 100).unwrap();

    // Double-sign conflicting epoch = 1 tickets at seq = 1
    let (pre1, tid1) = make_ticket_preimage(1, &vid, 1, 1, &owner_h, &prov_h, &cons_h, 50, 200, 10, 0, 5, 0, 0, 0);
    let (pre2, tid2) = make_ticket_preimage(1, &vid, 1, 1, &owner_h, &prov_h, &cons_h, 60, 200, 10, 0, 5, 0, 0, 0);
    let held1 = make_held_ticket(&pre1, &tid1, 50, &owner_kp);
    let held2 = make_held_ticket(&pre2, &tid2, 60, &owner_kp);

    // Owner calls requestWithdraw -> must NOT increment vault.epoch!
    let gen = genesis();
    let ca = caddr();
    let wd_d = hdom(
        b"fort:frc134:sig:withdraw:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &0u64.to_le_bytes()],
    );
    let mut req_wd = SEL_REQUEST_WITHDRAW.to_vec();
    req_wd.extend_from_slice(&vid);
    push_prefixed(&mut req_wd, &owner_kp.sign(&wd_d));
    let unlock_bytes = call_contract(req_wd, None).unwrap();
    let unlock_h = u64::from_le_bytes(unlock_bytes.try_into().unwrap());
    assert_eq!(unlock_h, 100 + delay);

    // During withdrawalDelay, provider calls slashEquivocation -> MUST succeed, burn bond, freeze vault!
    set_height(150);
    let mut slash_pl = SEL_SLASH_EQUIVOCATION.to_vec();
    push_prefixed(&mut slash_pl, &held1);
    push_prefixed(&mut slash_pl, &held2);
    let slashed = call_contract(slash_pl, None).expect("slashEquivocation must succeed during withdrawalDelay");
    assert_eq!(u128::from_le_bytes(slashed.try_into().unwrap()), bond);
    assert_eq!(state_snapshot().custody_burned, bond);

    // After withdrawalDelay elapses, finalizeWithdraw MUST revert because vault is slashed!
    set_height(unlock_h + 1);
    let env = dummy_env();
    let eh = sha3(&env);
    let fw_d = hdom(
        b"fort:frc134:sig:finalize-withdraw:v1:",
        &[
            &CHAIN_ID.to_le_bytes(),
            &gen,
            &ca,
            &vid,
            &1u64.to_le_bytes(),
            &1u64.to_le_bytes(),
            &70u128.to_le_bytes(),
            &eh,
        ],
    );
    let mut fw_inner = Vec::new();
    fw_inner.extend_from_slice(&owner_kp.sign(&fw_d));
    fw_inner.extend_from_slice(&70u128.to_le_bytes());
    fw_inner.extend_from_slice(&env);
    let mut fw_pl = SEL_FINALIZE_WITHDRAW.to_vec();
    fw_pl.extend_from_slice(&vid);
    push_prefixed(&mut fw_pl, &fw_inner);
    assert!(call_contract(fw_pl, None).is_err(), "finalizeWithdraw MUST revert on slashed vault");
}

#[test]
fn frc003_completion_claim_rejects_backdating_and_requires_consumer_dack_and_payer_sig() {
    init_contract();
    let owner_kp = MockKp::from_seed([0xA1u8; 32]);
    let prov_kp = MockKp::from_seed([0xB2u8; 32]);
    let cons_kp = MockKp::from_seed([0xC3u8; 32]);
    let owner_h = register_key(&owner_kp);
    let prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();

    let bid = sha3(b"bucket-frc003");
    set_height(100);
    open_bucket_signed(&bid, &owner_kp, &prov_kp, 100, 500, 10).unwrap();

    let (pre, tid) = make_ticket_preimage(3, &bid, 1, 1, &owner_h, &prov_h, &cons_h, 50, 400, 20, 0, 5, 0, 0, 0);
    let held = make_held_ticket(&pre, &tid, 50, &owner_kp);
    let out_h = sha3(b"service-output");
    let gen = genesis();
    let ca = caddr();

    set_height(150);
    let dack_d = hdom(b"fort:frc134:sig:dack:v1:", &[&tid, &out_h, &150u64.to_le_bytes()]);
    let csig = cons_kp.sign(&dack_d);
    let mut eb = held.clone();
    eb.extend_from_slice(&out_h);
    eb.extend_from_slice(&150u64.to_le_bytes());
    eb.extend_from_slice(&cons_kp.pubkey);
    eb.extend_from_slice(&csig);

    let mk_claim = |dh: u64, ev_bytes: &[u8]| {
        let evh = sha3(&ev_bytes[286..]);
        let cd = hdom(
            b"fort:frc134:sig:completion:v1:",
            &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid, &dh.to_le_bytes(), &[0u8], &evh],
        );
        let bsig = prov_kp.sign(&cd);
        let mut pl = SEL_SUBMIT_COMPLETION_CLAIM.to_vec();
        pl.extend_from_slice(&tid);
        pl.extend_from_slice(&dh.to_le_bytes());
        pl.push(0u8);
        push_prefixed(&mut pl, ev_bytes);
        push_prefixed(&mut pl, &bsig);
        pl
    };

    // 1. Backdated dh = 0 < now (150) MUST revert!
    assert!(
        call_contract(mk_claim(0, &eb), None).is_err(),
        "backdated dh = 0 MUST revert"
    );
    assert!(
        call_contract(mk_claim(149, &eb), None).is_err(),
        "backdated dh < now MUST revert"
    );

    // 2. Missing consumer-signed DeliveryAck (only preimage) MUST revert!
    assert!(
        call_contract(mk_claim(150, &pre), None).is_err(),
        "missing DeliveryAck & payer_sig MUST revert"
    );

    // 3. Valid completion claim at now = 150 succeeds and anchors T_delivered = 150!
    assert_eq!(call_contract(mk_claim(150, &eb), None).unwrap(), vec![1]);
}

#[test]
fn frc004_open_bucket_pop_tier1_tier2_deduction_downstream_veto_and_insolvency_prorata() {
    init_contract();
    let alice_kp = MockKp::from_seed([0xA1u8; 32]);
    let router_kp = MockKp::from_seed([0xB2u8; 32]);
    let prov_kp = MockKp::from_seed([0xC3u8; 32]);
    let cons_kp = MockKp::from_seed([0xD4u8; 32]);
    let alice_h = register_key(&alice_kp);
    let router_h = register_key(&router_kp);
    let prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();

    // 1. openBucket without valid owner PoP MUST revert!
    let bid_bad = sha3(b"bucket-bad-pop");
    let mut bad_ob = SEL_OPEN_BUCKET.to_vec();
    bad_ob.extend_from_slice(&bid_bad);
    bad_ob.extend_from_slice(&alice_h);
    bad_ob.extend_from_slice(&prov_h);
    bad_ob.extend_from_slice(&100u128.to_le_bytes());
    bad_ob.extend_from_slice(&300u64.to_le_bytes());
    bad_ob.extend_from_slice(&10u64.to_le_bytes());
    push_prefixed(&mut bad_ob, &prov_kp.sign(b"wrong")); // wrong signer!
    assert!(call_contract(bad_ob, Some(100)).is_err(), "openBucket without owner PoP must revert");

    // 2. Tier 1 + Tier 2 double-settlement check:
    let bid = sha3(b"bucket-t1-t2");
    set_height(100);
    open_bucket_signed(&bid, &alice_kp, &prov_kp, 200, 300, 10).unwrap();

    // Settle tickets 1..=5 (20 each, total = 100) via Tier 1 at height 250
    let mut tb = Vec::new();
    tb.extend_from_slice(&5u16.to_le_bytes());
    for seq in 1..=5u64 {
        let (pre, tid) = make_ticket_preimage(3, &bid, 1, seq, &alice_h, &prov_h, &cons_h, 20, 200, 10, 0, 5, 0, 0, 0);
        let held = make_held_ticket(&pre, &tid, (seq as u128) * 20, &alice_kp);
        tb.extend_from_slice(&held);
        tb.push(0); // has_acc = 0 (AutoRelease, eligible at 215)
    }
    set_height(250);
    let env = dummy_env();
    let th = sha3(&tb);
    let eh = sha3(&env);
    let bd1 = hdom(
        b"fort:frc134:sig:settle-t1:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &bid, &1u64.to_le_bytes(), &th, &100u128.to_le_bytes(), &eh],
    );
    let mut st1_pl = SEL_SETTLE_BATCH_TIER1.to_vec();
    st1_pl.extend_from_slice(&bid);
    push_prefixed(&mut st1_pl, &tb);
    push_prefixed(&mut st1_pl, &prov_kp.sign(&bd1));
    push_prefixed(&mut st1_pl, &env);
    let r1 = call_contract(st1_pl, None).unwrap();
    assert_eq!(u128::from_le_bytes(r1.try_into().unwrap()), 100);

    // Now call settleCheckpointTier2(mseq = 5, cum = 100) -> MUST revert ("zero T2 payable"), NOT pay another 100!
    let cpd = hdom(
        b"fort:frc134:sig:tier2:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &bid, &1u64.to_le_bytes(), &5u64.to_le_bytes(), &100u128.to_le_bytes(), &215u64.to_le_bytes()],
    );
    let bd2 = hdom(b"fort:frc134:sig:tier2-ben:v1:", &[&cpd, &100u128.to_le_bytes(), &eh]);
    let mut st2_pl = SEL_SETTLE_CHECKPOINT_TIER2.to_vec();
    st2_pl.extend_from_slice(&bid);
    st2_pl.extend_from_slice(&1u64.to_le_bytes());
    st2_pl.extend_from_slice(&5u64.to_le_bytes());
    st2_pl.extend_from_slice(&100u128.to_le_bytes());
    st2_pl.extend_from_slice(&215u64.to_le_bytes());
    push_prefixed(&mut st2_pl, &alice_kp.sign(&cpd));
    push_prefixed(&mut st2_pl, &prov_kp.sign(&bd2));
    push_prefixed(&mut st2_pl, &env);
    assert!(
        call_contract(st2_pl, None).is_err(),
        "Tier 2 checkpoint covering already Tier-1-settled amount MUST revert with zero payable"
    );

    // 3. Downstream router bucket veto propagation (`dn`) with explicit router countersignature (`FRC-001`):
    let up_bid = sha3(b"bucket-up");
    let dn_bid = sha3(b"bucket-dn");
    open_bucket_signed(&up_bid, &alice_kp, &router_kp, 100, 400, 10).unwrap();
    open_bucket_signed(&dn_bid, &router_kp, &prov_kp, 100, 400, 10).unwrap();
    let (up_pre, up_tid) = make_ticket_preimage(4, &up_bid, 1, 1, &alice_h, &router_h, &cons_h, 30, 350, 10, 5, 5, 0, 0, 0);
    let up_held = make_held_ticket(&up_pre, &up_tid, 30, &alice_kp);
    let vd = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &up_tid, &up_bid, &dn_bid],
    );
    let dn_max_gross: u128 = 30;
    let dn_link_d = hdom(
        b"fort:frc134:sig:dn-link:v1:",
        &[
            &CHAIN_ID.to_le_bytes(),
            &gen,
            &ca,
            &up_tid,
            &up_bid,
            &dn_bid,
            &1u64.to_le_bytes(),
            &dn_max_gross.to_le_bytes(),
        ],
    );
    let mut veto_dn = SEL_VETO_TICKET.to_vec();
    veto_dn.extend_from_slice(&up_tid);
    push_prefixed(&mut veto_dn, &cons_kp.pubkey);
    push_prefixed(&mut veto_dn, &cons_kp.sign(&vd));
    veto_dn.extend_from_slice(&up_bid);
    veto_dn.extend_from_slice(&dn_bid);
    push_prefixed(&mut veto_dn, &up_held);
    veto_dn.extend_from_slice(&dn_max_gross.to_le_bytes());
    push_prefixed(&mut veto_dn, &router_kp.sign(&dn_link_d));
    let burned_before = state_snapshot().custody_burned;
    assert_eq!(call_contract(veto_dn, None).unwrap(), vec![1]);
    // Both upstream (30) AND downstream (30) buckets burned atomically = 60!
    assert_eq!(state_snapshot().custody_burned - burned_before, 60);

    // 4. Two-phase pro-rata insolvency & ExplicitAccept enforcement:
    let vid = sha3(b"vault-insolv");
    create_vault_signed(&vid, &alice_kp, &alice_kp, 20, 20, 100).unwrap(); // after 20 bond burn -> 80 FORT remaining
    let (t1_pre, t1_tid) = make_ticket_preimage(1, &vid, 1, 1, &alice_h, &router_h, &cons_h, 60, 200, 10, 0, 5, 0, 0, 0);
    let (t2_pre, t2_tid) = make_ticket_preimage(1, &vid, 1, 1, &alice_h, &prov_h, &cons_h, 60, 200, 10, 0, 5, 0, 0, 1); // ExplicitAccept!
    let t1_held = make_held_ticket(&t1_pre, &t1_tid, 60, &alice_kp);
    let t2_held = make_held_ticket(&t2_pre, &t2_tid, 60, &alice_kp);

    set_height(260);
    let mut slash_pl = SEL_SLASH_EQUIVOCATION.to_vec();
    push_prefixed(&mut slash_pl, &t1_held);
    push_prefixed(&mut slash_pl, &t2_held);
    call_contract(slash_pl, None).unwrap(); // slash_h = 260, close_h = 280, frozen_bal = 80

    // Phase 1: Creditor 2 (tpol = 1) WITHOUT AcceptAck MUST revert!
    let mut tb_no_acc = 1u16.to_le_bytes().to_vec();
    tb_no_acc.extend_from_slice(&t2_held);
    tb_no_acc.push(0); // has_acc = 0!
    let reg_d_bad = hdom(
        b"fort:frc134:sig:insolvency-reg:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &sha3(&tb_no_acc), &60u128.to_le_bytes()],
    );
    let mut ins_bad = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
    ins_bad.extend_from_slice(&vid);
    push_prefixed(&mut ins_bad, &tb_no_acc);
    push_prefixed(&mut ins_bad, &prov_kp.sign(&reg_d_bad));
    push_prefixed(&mut ins_bad, &[]);
    assert!(call_contract(ins_bad, None).is_err(), "ExplicitAccept without AcceptAck MUST revert in insolvency");

    // Phase 1: Both creditors register valid claims (60 each -> total_claims = 120 vs frozen_bal = 80)
    let mut tb1 = 1u16.to_le_bytes().to_vec();
    tb1.extend_from_slice(&t1_held);
    tb1.push(0);
    let reg_d1 = hdom(
        b"fort:frc134:sig:insolvency-reg:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &sha3(&tb1), &60u128.to_le_bytes()],
    );
    let mut ins1 = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
    ins1.extend_from_slice(&vid);
    push_prefixed(&mut ins1, &tb1);
    push_prefixed(&mut ins1, &router_kp.sign(&reg_d1));
    push_prefixed(&mut ins1, &[]);
    call_contract(ins1, None).unwrap();

    // Creditor 2 supplies valid AcceptAck
    let acc_sig = cons_kp.sign(&hdom(b"fort:frc134:sig:accept:v1:", &[&t2_tid]));
    let mut tb2 = 1u16.to_le_bytes().to_vec();
    tb2.extend_from_slice(&t2_held);
    tb2.push(1);
    tb2.extend_from_slice(&cons_kp.pubkey);
    tb2.extend_from_slice(&acc_sig);
    let reg_d2 = hdom(
        b"fort:frc134:sig:insolvency-reg:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &sha3(&tb2), &60u128.to_le_bytes()],
    );
    let mut ins2 = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
    ins2.extend_from_slice(&vid);
    push_prefixed(&mut ins2, &tb2);
    push_prefixed(&mut ins2, &prov_kp.sign(&reg_d2));
    push_prefixed(&mut ins2, &[]);
    call_contract(ins2, None).unwrap();

    // Phase 2 before close_h (280) MUST revert!
    let mut p2_early = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
    p2_early.extend_from_slice(&vid);
    push_prefixed(&mut p2_early, &router_h);
    push_prefixed(&mut p2_early, &router_kp.sign(b"early"));
    push_prefixed(&mut p2_early, &env);
    assert!(call_contract(p2_early, None).is_err(), "Phase 2 before close_h must revert");

    // Phase 2 at height 280: both creditors receive exact pro-rata share floor(60 * 80 / 120) = 40 FORT!
    set_height(280);
    for (ben_kp, ben_h) in [(&router_kp, router_h), (&prov_kp, prov_h)] {
        let th2 = sha3(&ben_h);
        let d2 = hdom(
            b"fort:frc134:sig:insolvency:v1:",
            &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &th2, &40u128.to_le_bytes(), &eh],
        );
        let mut p2 = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
        p2.extend_from_slice(&vid);
        push_prefixed(&mut p2, &ben_h);
        push_prefixed(&mut p2, &ben_kp.sign(&d2));
        push_prefixed(&mut p2, &env);
        let out = call_contract(p2, None).unwrap();
        assert_eq!(u128::from_le_bytes(out.try_into().unwrap()), 40);
    }
}

#[test]
fn frc004_probe_tier2_checkpoint_then_tier1_double_settlement() {
    init_contract();
    let alice_kp = MockKp::from_seed([0xA1u8; 32]);
    let prov_kp = MockKp::from_seed([0xC3u8; 32]);
    let cons_kp = MockKp::from_seed([0xD4u8; 32]);
    let alice_h = register_key(&alice_kp);
    let prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();

    let bid = sha3(b"bucket-t2-then-t1");
    set_height(100);
    open_bucket_signed(&bid, &alice_kp, &prov_kp, 200, 300, 10).unwrap();

    // Consumer issues tickets 1..=5 (20 FORT each, cumulative 100 FORT)
    let mut tb = Vec::new();
    tb.extend_from_slice(&5u16.to_le_bytes());
    for seq in 1..=5u64 {
        let (pre, tid) = make_ticket_preimage(3, &bid, 1, seq, &alice_h, &prov_h, &cons_h, 20, 200, 10, 0, 5, 0, 0, 0);
        let held = make_held_ticket(&pre, &tid, (seq as u128) * 20, &alice_kp);
        tb.extend_from_slice(&held);
        tb.push(0); // AutoRelease, eligible at 215
    }

    set_height(250);
    let env = dummy_env();
    let eh = sha3(&env);

    // 1. Provider settles tickets 1..=5 via Tier 2 checkpoint (mseq = 5, cum = 100)
    let cpd = hdom(
        b"fort:frc134:sig:tier2:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &bid, &1u64.to_le_bytes(), &5u64.to_le_bytes(), &100u128.to_le_bytes(), &215u64.to_le_bytes()],
    );
    let bd2 = hdom(b"fort:frc134:sig:tier2-ben:v1:", &[&cpd, &100u128.to_le_bytes(), &eh]);
    let mut st2_pl = SEL_SETTLE_CHECKPOINT_TIER2.to_vec();
    st2_pl.extend_from_slice(&bid);
    st2_pl.extend_from_slice(&1u64.to_le_bytes());
    st2_pl.extend_from_slice(&5u64.to_le_bytes());
    st2_pl.extend_from_slice(&100u128.to_le_bytes());
    st2_pl.extend_from_slice(&215u64.to_le_bytes());
    push_prefixed(&mut st2_pl, &alice_kp.sign(&cpd));
    push_prefixed(&mut st2_pl, &prov_kp.sign(&bd2));
    push_prefixed(&mut st2_pl, &env);
    let r2 = call_contract(st2_pl, None).unwrap();
    assert_eq!(u128::from_le_bytes(r2.try_into().unwrap()), 100);

    // 2. Provider now replays tickets 1..=5 via Tier 1 batch settlement!
    //    They were ALREADY settled by Tier 2 checkpoint mseq=5, so Tier 1 MUST reject!
    let th = sha3(&tb);
    let bd1 = hdom(
        b"fort:frc134:sig:settle-t1:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &bid, &1u64.to_le_bytes(), &th, &100u128.to_le_bytes(), &eh],
    );
    let mut st1_pl = SEL_SETTLE_BATCH_TIER1.to_vec();
    st1_pl.extend_from_slice(&bid);
    push_prefixed(&mut st1_pl, &tb);
    push_prefixed(&mut st1_pl, &prov_kp.sign(&bd1));
    push_prefixed(&mut st1_pl, &env);
    let r1 = call_contract(st1_pl, None);
    assert!(
        r1.is_err(),
        "FRC-004: Tier 1 batch MUST reject tickets seq <= Tier 2 lseq (got {r1:?})"
    );
}

#[test]
fn frc004_probe_tier2_blocks_veto_and_completion_claim() {
    init_contract();
    let alice_kp = MockKp::from_seed([0xA2u8; 32]);
    let prov_kp = MockKp::from_seed([0xC4u8; 32]);
    let cons_kp = MockKp::from_seed([0xD5u8; 32]);
    let alice_h = register_key(&alice_kp);
    let prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();

    let bid = sha3(b"bucket-t2-blocks-veto-cclm");
    set_height(100);
    open_bucket_signed(&bid, &alice_kp, &prov_kp, 200, 500, 10).unwrap();

    // Ticket seq = 1 (20 FORT, deadline = 400)
    let (pre, tid) = make_ticket_preimage(3, &bid, 1, 1, &alice_h, &prov_h, &cons_h, 20, 400, 10, 10, 5, 0, 0, 0);
    let held = make_held_ticket(&pre, &tid, 20, &alice_kp);

    set_height(250);
    let env = dummy_env();
    let eh = sha3(&env);
    let cpd = hdom(
        b"fort:frc134:sig:tier2:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &bid, &1u64.to_le_bytes(), &5u64.to_le_bytes(), &100u128.to_le_bytes(), &215u64.to_le_bytes()],
    );
    let bd2 = hdom(b"fort:frc134:sig:tier2-ben:v1:", &[&cpd, &100u128.to_le_bytes(), &eh]);
    let mut st2_pl = SEL_SETTLE_CHECKPOINT_TIER2.to_vec();
    st2_pl.extend_from_slice(&bid);
    st2_pl.extend_from_slice(&1u64.to_le_bytes());
    st2_pl.extend_from_slice(&5u64.to_le_bytes());
    st2_pl.extend_from_slice(&100u128.to_le_bytes());
    st2_pl.extend_from_slice(&215u64.to_le_bytes());
    push_prefixed(&mut st2_pl, &alice_kp.sign(&cpd));
    push_prefixed(&mut st2_pl, &prov_kp.sign(&bd2));
    push_prefixed(&mut st2_pl, &env);
    let r2 = call_contract(st2_pl, None).unwrap();
    assert_eq!(u128::from_le_bytes(r2.try_into().unwrap()), 100);

    // 1. handle_veto on ticket seq = 1 <= lseq = 5 MUST reject ("already settled via Tier 2")
    let vd = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid, &bid, &[0u8; 32]],
    );
    let mut veto_pl = SEL_VETO_TICKET.to_vec();
    veto_pl.extend_from_slice(&tid);
    push_prefixed(&mut veto_pl, &cons_kp.pubkey);
    push_prefixed(&mut veto_pl, &cons_kp.sign(&vd));
    veto_pl.extend_from_slice(&bid);
    veto_pl.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut veto_pl, &held);
    let r_veto = call_contract(veto_pl, None);
    assert!(
        r_veto.is_err(),
        "FRC-004: handle_veto MUST reject ticket seq <= Tier 2 lseq (got {r_veto:?})"
    );

    // 2. handle_completion_claim on ticket seq = 1 <= lseq = 5 MUST reject ("already settled via Tier 2")
    let out_h = sha3(b"svc-out");
    let dack_d = hdom(b"fort:frc134:sig:dack:v1:", &[&tid, &out_h, &250u64.to_le_bytes()]);
    let csig = cons_kp.sign(&dack_d);
    let mut eb = held;
    eb.extend_from_slice(&out_h);
    eb.extend_from_slice(&250u64.to_le_bytes());
    eb.extend_from_slice(&cons_kp.pubkey);
    eb.extend_from_slice(&csig);
    let evh = sha3(&eb[286..]);
    let cd = hdom(
        b"fort:frc134:sig:completion:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid, &250u64.to_le_bytes(), &[0u8], &evh],
    );
    let mut cc_pl = SEL_SUBMIT_COMPLETION_CLAIM.to_vec();
    cc_pl.extend_from_slice(&tid);
    cc_pl.extend_from_slice(&250u64.to_le_bytes());
    cc_pl.push(0u8);
    push_prefixed(&mut cc_pl, &eb);
    push_prefixed(&mut cc_pl, &prov_kp.sign(&cd));
    let r_cc = call_contract(cc_pl, None);
    assert!(
        r_cc.is_err(),
        "FRC-004: handle_completion_claim MUST reject ticket seq <= Tier 2 lseq (got {r_cc:?})"
    );
}

#[test]
fn frc001_downstream_veto_blocks_uncollateralized_and_uncountersigned_router_burn() {
    init_contract();
    let attacker_kp = MockKp::from_seed([0xE1u8; 32]);
    let router_kp = MockKp::from_seed([0xE2u8; 32]);
    let prov_kp = MockKp::from_seed([0xE3u8; 32]);
    let atk_h = register_key(&attacker_kp);
    let router_h = register_key(&router_kp);
    let _prov_h = register_key(&prov_kp);
    let gen = genesis();
    let ca = caddr();

    // Honest router opens a funded 1,000-FORT downstream bucket `dn`.
    let dn_bid = sha3(b"honest-router-dn");
    open_bucket_signed(&dn_bid, &router_kp, &prov_kp, 1_000, 400, 10).unwrap();

    // Attacker creates a 0-FORT ConsumerVault `up_vid` (bond = 0, deposit = 0) and issues a
    // self-signed 1,000-FORT Burn ticket naming honest `router_h` as beneficiary!
    let up_vid = sha3(b"attacker-zero-vault");
    create_vault_signed(&up_vid, &attacker_kp, &attacker_kp, 20, 0, 0).unwrap();
    let (pre, tid) = make_ticket_preimage(
        1, &up_vid, 1, 1, &atk_h, &router_h, &atk_h, 1_000, 350, 10, 5, 5, 0, 0, 0,
    );
    let held = make_held_ticket(&pre, &tid, 1_000, &attacker_kp);
    let vd = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid, &up_vid, &dn_bid],
    );

    // 1. Without router linkage fields -> MUST REVERT!
    let mut veto_no_link = SEL_VETO_TICKET.to_vec();
    veto_no_link.extend_from_slice(&tid);
    push_prefixed(&mut veto_no_link, &attacker_kp.pubkey);
    push_prefixed(&mut veto_no_link, &attacker_kp.sign(&vd));
    veto_no_link.extend_from_slice(&up_vid);
    veto_no_link.extend_from_slice(&dn_bid);
    push_prefixed(&mut veto_no_link, &held);
    assert!(
        call_contract(veto_no_link, None).is_err(),
        "FRC-001: downstream veto without router countersignature MUST revert"
    );

    // 2. With forged attacker signature masquerading as router -> MUST REVERT!
    let fake_d = hdom(
        b"fort:frc134:sig:dn-link:v1:",
        &[
            &CHAIN_ID.to_le_bytes(),
            &gen,
            &ca,
            &tid,
            &up_vid,
            &dn_bid,
            &1u64.to_le_bytes(),
            &1_000u128.to_le_bytes(),
        ],
    );
    let mut veto_forged = SEL_VETO_TICKET.to_vec();
    veto_forged.extend_from_slice(&tid);
    push_prefixed(&mut veto_forged, &attacker_kp.pubkey);
    push_prefixed(&mut veto_forged, &attacker_kp.sign(&vd));
    veto_forged.extend_from_slice(&up_vid);
    veto_forged.extend_from_slice(&dn_bid);
    push_prefixed(&mut veto_forged, &held);
    veto_forged.extend_from_slice(&1_000u128.to_le_bytes());
    push_prefixed(&mut veto_forged, &attacker_kp.sign(&fake_d));
    assert!(
        call_contract(veto_forged, None).is_err(),
        "FRC-001: forged downstream linkage signature MUST revert"
    );

    // 3. Even WITH a real router signature, a 0-FORT uncollateralized upstream vault MUST NOT burn `dn`!
    let mut veto_zero_coll = SEL_VETO_TICKET.to_vec();
    veto_zero_coll.extend_from_slice(&tid);
    push_prefixed(&mut veto_zero_coll, &attacker_kp.pubkey);
    push_prefixed(&mut veto_zero_coll, &attacker_kp.sign(&vd));
    veto_zero_coll.extend_from_slice(&up_vid);
    veto_zero_coll.extend_from_slice(&dn_bid);
    push_prefixed(&mut veto_zero_coll, &held);
    veto_zero_coll.extend_from_slice(&1_000u128.to_le_bytes());
    push_prefixed(&mut veto_zero_coll, &router_kp.sign(&fake_d));
    let err = call_contract(veto_zero_coll, None).unwrap_err();
    assert!(
        err.contains("uncollateralized"),
        "FRC-001: 0-collateral upstream veto MUST be rejected (got: {err})"
    );

    // Honest router's 1,000-FORT bucket MUST remain 100% intact (0 burned)!
    let snap = state_snapshot();
    assert_eq!(snap.custody_burned, 0);
    assert_eq!(snap.buckets[&dn_bid].balance, 1_000);
}

#[test]
fn frc001_downstream_veto_respects_max_gross_and_upstream_collateral_caps() {
    init_contract();
    let alice_kp = MockKp::from_seed([0xF1u8; 32]);
    let router_kp = MockKp::from_seed([0xF2u8; 32]);
    let prov_kp = MockKp::from_seed([0xF3u8; 32]);
    let cons_kp = MockKp::from_seed([0xF4u8; 32]);
    let alice_h = register_key(&alice_kp);
    let router_h = register_key(&router_kp);
    let _prov_h = register_key(&prov_kp);
    let cons_h = cons_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();

    // Case A: max_gross (35) < p.gross (80) <= up_collateral (100) -> upstream burns 80, downstream burns ONLY 35!
    let up_bid = sha3(b"bucket-up-cap-a");
    let dn_bid = sha3(b"bucket-dn-cap-a");
    open_bucket_signed(&up_bid, &alice_kp, &router_kp, 100, 400, 10).unwrap();
    open_bucket_signed(&dn_bid, &router_kp, &prov_kp, 200, 400, 10).unwrap();

    let (pre_a, tid_a) = make_ticket_preimage(4, &up_bid, 1, 1, &alice_h, &router_h, &cons_h, 80, 350, 10, 5, 5, 0, 0, 0);
    let held_a = make_held_ticket(&pre_a, &tid_a, 80, &alice_kp);
    let vd_a = hdom(b"fort:frc134:sig:veto:v2:", &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid_a, &up_bid, &dn_bid]);
    let max_gross_a: u128 = 35;
    let link_a = hdom(
        b"fort:frc134:sig:dn-link:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid_a, &up_bid, &dn_bid, &1u64.to_le_bytes(), &max_gross_a.to_le_bytes()],
    );
    let mut pl_a = SEL_VETO_TICKET.to_vec();
    pl_a.extend_from_slice(&tid_a);
    push_prefixed(&mut pl_a, &cons_kp.pubkey);
    push_prefixed(&mut pl_a, &cons_kp.sign(&vd_a));
    pl_a.extend_from_slice(&up_bid);
    pl_a.extend_from_slice(&dn_bid);
    push_prefixed(&mut pl_a, &held_a);
    pl_a.extend_from_slice(&max_gross_a.to_le_bytes());
    push_prefixed(&mut pl_a, &router_kp.sign(&link_a));
    assert_eq!(call_contract(pl_a, None).unwrap(), vec![1]);
    let snap_a = state_snapshot();
    assert_eq!(snap_a.buckets[&up_bid].balance, 20, "upstream burns 80");
    assert_eq!(snap_a.buckets[&dn_bid].balance, 165, "downstream burns ONLY max_gross = 35");

    // Case B: remaining up_collateral (20) < max_gross (60) <= p.gross (70) -> upstream burns 20, downstream burns ONLY 20!
    let (pre_b, tid_b) = make_ticket_preimage(4, &up_bid, 1, 2, &alice_h, &router_h, &cons_h, 70, 350, 10, 5, 5, 0, 0, 0);
    let held_b = make_held_ticket(&pre_b, &tid_b, 150, &alice_kp);
    let vd_b = hdom(b"fort:frc134:sig:veto:v2:", &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid_b, &up_bid, &dn_bid]);
    let max_gross_b: u128 = 60;
    let link_b = hdom(
        b"fort:frc134:sig:dn-link:v1:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &tid_b, &up_bid, &dn_bid, &1u64.to_le_bytes(), &max_gross_b.to_le_bytes()],
    );
    let mut pl_b = SEL_VETO_TICKET.to_vec();
    pl_b.extend_from_slice(&tid_b);
    push_prefixed(&mut pl_b, &cons_kp.pubkey);
    push_prefixed(&mut pl_b, &cons_kp.sign(&vd_b));
    pl_b.extend_from_slice(&up_bid);
    pl_b.extend_from_slice(&dn_bid);
    push_prefixed(&mut pl_b, &held_b);
    pl_b.extend_from_slice(&max_gross_b.to_le_bytes());
    push_prefixed(&mut pl_b, &router_kp.sign(&link_b));
    assert_eq!(call_contract(pl_b, None).unwrap(), vec![1]);
    let snap_b = state_snapshot();
    assert_eq!(snap_b.buckets[&up_bid].balance, 0, "upstream burns remaining 20");
    assert_eq!(snap_b.buckets[&dn_bid].balance, 145, "downstream burn capped to upstream collateral 20 (165 - 20 = 145)");
}

#[test]
fn frc002_insolvency_admits_future_eligible_tickets_and_blocks_frozen_vault_burns() {
    init_contract();
    let owner_kp = MockKp::from_seed([0x71u8; 32]);
    let cred1_kp = MockKp::from_seed([0x72u8; 32]);
    let cred2_kp = MockKp::from_seed([0x73u8; 32]);
    let cons_kp = MockKp::from_seed([0x74u8; 32]);
    let owner_h = register_key(&owner_kp);
    let cred1_h = register_key(&cred1_kp);
    let cred2_h = register_key(&cred2_kp);
    let cons_h = cons_kp.pk_hash();
    let gen = genesis();
    let ca = caddr();

    // Vault funded with 100 FORT (bond = 20 -> frozen_bal = 80 after slash).
    let vid = sha3(b"vault-frc002-insolv");
    set_height(100);
    create_vault_signed(&vid, &owner_kp, &owner_kp, 20, 20, 100).unwrap();

    // Equivocating tickets at seq = 1:
    // - t1 (cred1): T_claim_eligible = 200 + 10 + 0 + 5 = 215 <= slash_h (260)
    // - t2 (cred2): T_claim_eligible = 500 + 10 + 0 + 5 = 515 > close_h (280)! (Pre-freeze long-horizon ticket!)
    let (t1_pre, t1_tid) = make_ticket_preimage(1, &vid, 1, 1, &owner_h, &cred1_h, &cons_h, 60, 200, 10, 0, 5, 0, 0, 0);
    let (t2_pre, t2_tid) = make_ticket_preimage(1, &vid, 1, 1, &owner_h, &cred2_h, &cons_h, 60, 500, 10, 0, 5, 0, 0, 0);
    let t1_held = make_held_ticket(&t1_pre, &t1_tid, 60, &owner_kp);
    let t2_held = make_held_ticket(&t2_pre, &t2_tid, 60, &owner_kp);

    // Additional pre-freeze ticket at seq = 2 that consumer attempts to burn via vetoTicket AFTER freeze!
    let (t3_pre, t3_tid) = make_ticket_preimage(1, &vid, 1, 2, &owner_h, &cred1_h, &cons_h, 50, 400, 10, 0, 5, 0, 0, 0);
    let t3_held = make_held_ticket(&t3_pre, &t3_tid, 110, &owner_kp);

    set_height(260);
    let mut slash_pl = SEL_SLASH_EQUIVOCATION.to_vec();
    push_prefixed(&mut slash_pl, &t1_held);
    push_prefixed(&mut slash_pl, &t2_held);
    call_contract(slash_pl, None).unwrap(); // slash_h = 260, close_h = 280, frozen_bal = 80

    // 1. Veto burning from frozen vault MUST REVERT, preserving frozen_bal = 80!
    let vd3 = hdom(
        b"fort:frc134:sig:veto:v2:",
        &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &t3_tid, &vid, &[0u8; 32]],
    );
    let mut veto_frozen = SEL_VETO_TICKET.to_vec();
    veto_frozen.extend_from_slice(&t3_tid);
    push_prefixed(&mut veto_frozen, &cons_kp.pubkey);
    push_prefixed(&mut veto_frozen, &cons_kp.sign(&vd3));
    veto_frozen.extend_from_slice(&vid);
    veto_frozen.extend_from_slice(&[0u8; 32]);
    push_prefixed(&mut veto_frozen, &t3_held);
    let err = call_contract(veto_frozen, None).unwrap_err();
    assert!(
        err.contains("vault frozen"),
        "FRC-002: burn veto on frozen vault MUST revert (got: {err})"
    );
    assert_eq!(state_snapshot().custody_burned, 20, "only bond (20) burned, frozen estate (80) intact");

    // 2. Phase 1 at height 265 (< close_h 280): BOTH cred1 (eligible 215) AND cred2 (eligible 515 > close_h 280!)
    //    MUST be admitted cleanly!
    set_height(265);
    for (held, cred_kp) in [(&t1_held, &cred1_kp), (&t2_held, &cred2_kp)] {
        let mut tb = 1u16.to_le_bytes().to_vec();
        tb.extend_from_slice(held);
        tb.push(0); // AutoRelease
        let reg_d = hdom(
            b"fort:frc134:sig:insolvency-reg:v1:",
            &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &sha3(&tb), &60u128.to_le_bytes()],
        );
        let mut ins = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
        ins.extend_from_slice(&vid);
        push_prefixed(&mut ins, &tb);
        push_prefixed(&mut ins, &cred_kp.sign(&reg_d));
        push_prefixed(&mut ins, &[]);
        let out = call_contract(ins, None).expect("FRC-002: pre-freeze ticket must register in Phase 1");
        assert_eq!(u128::from_le_bytes(out.try_into().unwrap()), 60);
    }

    // 3. Phase 2 at height 280: both creditors receive exact fair pro-rata payout floor(60 * 80 / 120) = 40 FORT!
    set_height(280);
    let env = dummy_env();
    let eh = sha3(&env);
    for (cred_kp, cred_h) in [(&cred1_kp, cred1_h), (&cred2_kp, cred2_h)] {
        let th2 = sha3(&cred_h);
        let d2 = hdom(
            b"fort:frc134:sig:insolvency:v1:",
            &[&CHAIN_ID.to_le_bytes(), &gen, &ca, &vid, &1u64.to_le_bytes(), &th2, &40u128.to_le_bytes(), &eh],
        );
        let mut p2 = SEL_CLAIM_INSOLVENCY_PRO_RATA.to_vec();
        p2.extend_from_slice(&vid);
        push_prefixed(&mut p2, &cred_h);
        push_prefixed(&mut p2, &cred_kp.sign(&d2));
        push_prefixed(&mut p2, &env);
        let out = call_contract(p2, None).expect("FRC-002: Phase 2 pro-rata payout must stay solvent");
        assert_eq!(u128::from_le_bytes(out.try_into().unwrap()), 40);
    }
}
