use std::sync::Arc;

use fort_crypto::{
    compute_fip103_sponsor_pop_digest, compute_value_commitment, random_bytes, sha3_256, Address,
    EncryptedNote, PqKeypair, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine,
    NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bft::{BftVote, BftVoteType, QuorumCertificate},
    economics::SupplySnapshot,
    types::{ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness},
    upgrade::ProtocolSchedule,
    FortNode, NodeConfig,
};
use fort_state::{
    treasury::{
        dao_treasury_address_for_chain, vesting_contract_address_for_chain,
        DEFAULT_MARANAIA_VESTING_GENESIS_MS, MAINNET_CHAIN_ID, MARANAIA_CHAIN_ID,
    },
    vesting::FORT,
    MemoryStateProvider,
};
use fort_vm::FortVm;

const VESTING_WASM: &[u8] = include_bytes!("../../../contracts/TreasuryVesting.wasm");
const GRANTS_DAO_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.v0810.wasm");
const GRANTS_DAO_V095_WASM: &[u8] = include_bytes!("../../../contracts/FortitudeGrantsDAO.wasm");

fn fip4_sel(sig: &str) -> [u8; 4] {
    let h = sha3_256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

#[tokio::test]
async fn maranaia_genesis_vesting_feeds_grants_dao_pools_and_preserves_fip104() {
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MARANAIA_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v16_defaults().unwrap();
    let node = FortNode::new(cfg, provider, vm);

    let caller_wallet = ShieldedWallet::generate().unwrap();
    let dao_expected = dao_treasury_address_for_chain(MARANAIA_CHAIN_ID);
    let authority_tag = caller_wallet.derive_caller_tag(&dao_expected, None);

    let (dao_addr, v_addrs, _roots) = node
        .install_monetary_policy_genesis(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_WASM,
            authority_tag,
        )
        .await
        .unwrap();

    assert_eq!(dao_addr, dao_expected);
    for i in 0..5u8 {
        assert_eq!(
            v_addrs[i as usize],
            vesting_contract_address_for_chain(MARANAIA_CHAIN_ID, i)
        );
    }

    // Mint a testnet caller note to pay fixed base fees for calling setPoolQuarterlyCap + release()
    let pay_addr = caller_wallet.payment_address();
    let (_, _, _) = node
        .mint_genesis_shielded_note_deterministic(
            &pay_addr,
            100 * FORT,
            b"caller-gas",
            &[0x11; 32],
            [0x22; 32],
        )
        .unwrap();

    let mut next_height = 1u64;
    let block_ts = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 1_000; // 1s after genesis -> 10% initial unlock live!

    let exec_call = |target: Address, payload: Vec<u8>, height: u64, ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        let caller_wallet = caller_wallet.clone();
        async move {
            let fee = 3_000_000_000_000u128; // 0.002 FORT >= FIP-100 ContractCall floor for 2M gas
            let notes = node.list_notes(0, 1000).unwrap();
            let mut chosen = None;
            for rec in notes.iter().rev() {
                if let Some(n) = caller_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    let nf = caller_wallet.nullifier_for(&n);
                    if n.asset_id == NATIVE_FORT_ASSET_ID
                        && n.value >= fee
                        && !node.provider().has_nullifier(&nf).unwrap()
                    {
                        chosen = Some((rec.leaf_index, n, nf));
                        break;
                    }
                }
            }
            let (leaf_idx, spend_note, nf0) = chosen.expect("unspent caller note");
            let path0 = node
                .provider()
                .note_merkle_path(leaf_idx)
                .unwrap()
                .expect("merkle path");
            let anchor_root = path0.compute_root(&spend_note.commitment());
            let change_val = spend_note.value - fee;
            let (change_note, enc_change) = EncryptedNote::seal(
                &caller_wallet.payment_address(),
                change_val,
                NATIVE_FORT_ASSET_ID,
                b"change",
            )
            .unwrap();
            let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
            let (dummy_w, dummy_nf) = caller_wallet.dummy_spend().unwrap();
            let val_blinding = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(0, &val_blinding);
            let caller_tag = caller_wallet.derive_caller_tag(&target, None);
            let body = TxBody {
                chain_id: MARANAIA_CHAIN_ID,
                gas_limit: 2_000_000,
                gas_price: 1,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf0, dummy_nf],
                    output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                    encrypted_notes: vec![enc_change, enc_dummy],
                    fee,
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    caller_tag,
                    target_contract: Some(target),
                    deploy_salt: None,
                    payload,
                    fee_sponsor: None,
                }),
            };
            let proto = node.active_protocol_params(height).protocol_version;
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
                .expect("public inputs");
            let proof = StarkShieldedEngine::prove_for_protocol(
                &caller_wallet,
                &[SpendWitness::real(spend_note, path0), dummy_w],
                &[change_note, dummy_note],
                0,
                &val_blinding,
                None,
                &pub_inputs,
                proto,
            )
            .unwrap();
            let tx = TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            };
            node.submit_tx(tx).unwrap();
            let staged = node
                .build_block_proposal(0, ts, None, vec![])
                .await
                .unwrap();
            assert_eq!(staged.block.receipts.len(), 1);
            assert_eq!(
                staged.block.receipts[0].status, "Success",
                "tx reverted: {:?}",
                staged.block.receipts[0]
            );
            let comm_root = staged.block.header.committee_root;
            let profile = node.active_protocol_params(height).consensus_profile_digest();
            let signer = fort_crypto::LocalKeypairSigner::new(val_kp.clone());
            let vote = BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                comm_root,
                Some(profile),
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
        }
    };

    // 1. Verify initial grantAuthority can configure quarterly caps directly (already initialized at height 0!)
    let mut cap_payload = fip4_sel("setPoolQuarterlyCap(u8,uint128)").to_vec();
    cap_payload.push(1u8);
    cap_payload.extend_from_slice(&(350_000 * FORT).to_le_bytes());
    exec_call(dao_addr, cap_payload, next_height, block_ts).await;
    next_height += 1;

    // 2. Permissionlessly call release() (0x21ad0309) on ALL 5 vesting contracts (0..=4)!
    let release_sel = vec![0x21, 0xad, 0x03, 0x09];
    for role in 0..5usize {
        exec_call(v_addrs[role], release_sel.clone(), next_height, block_ts).await;
        next_height += 1;
    }

    // 3. Verify all 4 DAO pools received their exact 10% initial genesis unlock (+1s linear)!
    //    (15M / 6M / 7M / 2M -> 1.5M / 600K / 700K / 200K initial unlock)
    let expected_min = [
        1_500_000 * FORT,
        600_000 * FORT,
        700_000 * FORT,
        200_000 * FORT,
    ];
    let mut sum_dao = 0u128;
    for pool_id in 1..=4u8 {
        let mut q = fip4_sel("getPoolAccounting(u8)").to_vec();
        q.push(pool_id);
        let out = node
            .call_contract_readonly(dao_addr, [0u8; 32], q)
            .await
            .unwrap();
        let avail = u128::from_le_bytes(out[0..16].try_into().unwrap());
        assert!(
            avail >= expected_min[(pool_id - 1) as usize],
            "pool {pool_id} avail {avail} < expected {}",
            expected_min[(pool_id - 1) as usize]
        );
        sum_dao += avail;
    }

    // 4. Verify FIP-104 SupplySnapshot & exact custody backing!
    // Unvested 40M vesting schedule principal MUST NOT inflate total_emitted or issued_net_of_burns.
    let snap: SupplySnapshot = node.supply_snapshot();
    snap.verify_invariants_for_chain(MARANAIA_CHAIN_ID).unwrap();
    assert_eq!(snap.genesis_initial_minted, 0);
    assert!(snap.grexie_treasury_emitted >= fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT);
    assert!(snap.ecosystem_grants_emitted >= 1_500_000 * FORT);
    assert!(snap.community_adoption_emitted >= 600_000 * FORT);
    assert!(snap.security_research_emitted >= 700_000 * FORT);
    assert!(snap.sponsored_transactions_emitted >= 200_000 * FORT);
    assert_eq!(snap.total_emitted, snap.treasury_vested_emitted().unwrap());
    assert!(snap.total_emitted < 6_000_000 * FORT, "unvested principal must not be counted in certified supply");
    assert_eq!(
        snap.total_contract_custody,
        sum_dao + fort_state::vesting::GREXIE_POOLS_TOTAL_CAP
    );
    assert!(sum_dao >= 3_000_000 * FORT);
    println!(
        "VERIFIED Maranaia (4314) genesis DAO={} sum_dao={} FORT custody_ok=true",
        dao_addr.to_bech32m(),
        sum_dao / FORT
    );
    println!("  Grexie Vesting (0): {}", v_addrs[0].to_bech32m());
    println!("  Pool 1 Ecosystem (1): {}", v_addrs[1].to_bech32m());
    println!("  Pool 2 Community (2): {}", v_addrs[2].to_bech32m());
    println!("  Pool 3 Security  (3): {}", v_addrs[3].to_bech32m());
    println!("  Pool 4 Sponsored (4): {}", v_addrs[4].to_bech32m());
}

fn build_dao001_bridge_component() -> Vec<u8> {
    let wat = r#"
(component
  (import "solid:chain-ctx/context@0.1.0"
    (instance $ctx
      (export "call-contract" (func (param "target-addr" (list u8)) (param "payload" (list u8)) (param "value-le" (list u8)) (result (result (list u8) (error string)))))
    )
  )
  (alias export $ctx "call-contract" (func $call-contract))

  (core module $mem_mod
    (memory (export "memory") 4 16)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "cabi_realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (i32.and (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "cabi_realloc" (core func $realloc))
  (core func $c_call_contract (canon lower (func $call-contract) (memory $mem) (realloc $realloc)))

  (core module $logic
    (import "env" "memory" (memory 4 16))
    (import "env" "cabi_realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
    (import "host" "call-contract" (func $call_contract (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 1056) "bad-cmd")

    (func $memcpy (param $dst i32) (param $src i32) (param $len i32)
      (local $i i32)
      (block $brk
        (loop $lp
          (br_if $brk (i32.ge_u (local.get $i) (local.get $len)))
          (i32.store8 (i32.add (local.get $dst) (local.get $i))
            (i32.load8_u (i32.add (local.get $src) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $lp))))

    (func $ret_ok (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 0))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048))

    (func $ret_err (param $ptr i32) (param $len i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 1))
      (i32.store (i32.const 2052) (local.get $ptr))
      (i32.store (i32.const 2056) (local.get $len))
      (i32.const 2048))

    (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
      (local $cmd i32) (local $out i32) (local $rptr i32) (local $rlen i32)
      (local $val_len i32) (local $v_nonzero i32) (local $i i32)
      (if (i32.eqz (local.get $len))
        (then (return (call $ret_err (i32.const 1056) (i32.const 7)))))
      (local.set $cmd (i32.load8_u (local.get $ptr)))

      ;; 0x0A: call-contract(target[1..33], inner[49..], value_le[33..49]); propagates Err as contract revert!
      (if (i32.eq (local.get $cmd) (i32.const 10))
        (then
          (local.set $v_nonzero (i32.const 0))
          (local.set $i (i32.const 0))
          (block $vb (loop $vl
            (br_if $vb (i32.ge_u (local.get $i) (i32.const 16)))
            (if (i32.ne (i32.load8_u (i32.add (i32.add (local.get $ptr) (i32.const 33)) (local.get $i))) (i32.const 0))
              (then (local.set $v_nonzero (i32.const 1))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $vl)))
          (local.set $val_len (select (i32.const 16) (i32.const 0) (local.get $v_nonzero)))
          (call $call_contract
            (i32.add (local.get $ptr) (i32.const 1)) (i32.const 32)
            (i32.add (local.get $ptr) (i32.const 49)) (i32.sub (local.get $len) (i32.const 49))
            (i32.add (local.get $ptr) (i32.const 33)) (local.get $val_len)
            (i32.const 4096))
          (local.set $rptr (i32.load (i32.const 4100)))
          (local.set $rlen (i32.load (i32.const 4104)))
          (if (i32.ne (i32.load8_u (i32.const 4096)) (i32.const 0))
            (then (return (call $ret_err (local.get $rptr) (local.get $rlen)))))
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (local.get $rlen)))
          (call $memcpy (local.get $out) (local.get $rptr) (local.get $rlen))
          (return (call $ret_ok (local.get $out) (local.get $rlen)))))

      (call $ret_err (i32.const 1056) (i32.const 7))
    )
  )

  (core instance $host (export "call-contract" (func $c_call_contract)))
  (core instance $env
    (export "memory" (memory $mem))
    (export "cabi_realloc" (func $realloc))
  )
  (core instance $inst (instantiate $logic (with "env" (instance $env)) (with "host" (instance $host))))
  (alias core export $inst "execute" (core func $core_exec))
  (func $exec (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $core_exec) (memory $mem) (realloc $realloc)))
  (export "execute" (func $exec))
)
"#;
    wat::parse_str(wat).expect("parse dao001 bridge WAT")
}

#[tokio::test]
async fn dao_001_grants_dao_fort103f_and_fort103r_block_execution_and_conservation() {
    use fort_crypto::ShieldedProof;
    use fort_node::types::FeeSponsorAuth;
    use fort_state::{
        fip103_sponsor_registry_address, Account, ChainMeta, ContractCustodyState, StateProvider,
        StateWriteBatch, SupplyState, SupplyStateExt,
    };

    const DAY_MS: u64 = 86_400_000;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MARANAIA_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v16_defaults().unwrap();
    let comp = build_dao001_bridge_component();
    let prep = vm.prepare_contract_onchain(&comp).unwrap();
    let dao_addr = dao_treasury_address_for_chain(MARANAIA_CHAIN_ID);
    let other_contract = Address([0xD1; 32]);
    let eoa_addr = Address([0xE0; 32]);
    let vesting0_addr = vesting_contract_address_for_chain(MARANAIA_CHAIN_ID, 0);
    let initial_custody = 10_000 * FORT;

    // Seed genesis custody contract at canonical `dao_treasury_address_for_chain(MARANAIA_CHAIN_ID)`
    // (`10,000 FORT`) + secondary contract + vesting placeholder + matching FIP-104 SupplySnapshot & SupplyStateExt
    let mut init_supply = SupplySnapshot::genesis_baseline(MARANAIA_CHAIN_ID);
    init_supply.total_contract_custody = initial_custody;
    let mut seed = StateWriteBatch::default();
    seed.code
        .insert(prep.code_hash, prep.component_bytes.clone());
    seed.accounts.insert(
        dao_addr,
        Account {
            nonce: 0,
            balance: initial_custody,
            storage_root: [0; 32],
            code_hash: Some(prep.code_hash),
        },
    );
    seed.accounts.insert(
        other_contract,
        Account {
            nonce: 0,
            balance: 0,
            storage_root: [0; 32],
            code_hash: Some(prep.code_hash),
        },
    );
    seed.accounts.insert(
        vesting0_addr,
        Account {
            nonce: 0,
            balance: 0,
            storage_root: [0; 32],
            code_hash: Some(prep.code_hash),
        },
    );
    seed.custody_updates.insert(
        dao_addr,
        ContractCustodyState {
            custody_balance: initial_custody,
            ..Default::default()
        },
    );
    let mut init_meta = ChainMeta::default();
    init_meta.supply_snapshot = Some(SupplyState::from(init_supply));
    seed.meta = Some(init_meta);
    seed.supply_ext = Some(SupplyStateExt {
        unspent_sponsor_budgets: 0,
        testnet_genesis_liquid: initial_custody,
        deferred_escrow_total: 0,
    });
    provider.commit_batch(seed).unwrap();

    let node = FortNode::new(cfg, provider.clone(), vm);
    let user_wallet = ShieldedWallet::generate().unwrap();
    node.mint_genesis_shielded_note_deterministic(
        &user_wallet.payment_address(),
        100 * FORT,
        b"dao001-gas",
        &[0x31; 32],
        [0x32; 32],
    )
    .unwrap();

    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
    let reg_addr = fip103_sponsor_registry_address();
    let base_ts = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 1_000;
    let expires_ms = base_ts + 60 * DAY_MS;

    let build_fort103f_call = |amount: u128| {
        let mut f103 = Vec::with_capacity(112);
        f103.extend_from_slice(b"FORT103F");
        f103.extend_from_slice(&sponsor_id);
        f103.extend_from_slice(&(5_000_000_000_000u128).to_le_bytes()); // max_fee_per_tx
        f103.extend_from_slice(&(100 * FORT).to_le_bytes()); // max_spend_per_epoch
        f103.extend_from_slice(dao_addr.as_bytes()); // target_contract = dao_addr
        f103.extend_from_slice(&expires_ms.to_le_bytes());
        let mut pl = vec![0x0A];
        pl.extend_from_slice(reg_addr.as_bytes());
        pl.extend_from_slice(&amount.to_le_bytes());
        pl.extend_from_slice(&f103);
        pl
    };

    let build_fort103r_call = || {
        let mut r103 = Vec::with_capacity(72);
        r103.extend_from_slice(b"FORT103R");
        r103.extend_from_slice(&sponsor_id);
        r103.extend_from_slice(dao_addr.as_bytes());
        let mut pl = vec![0x0A];
        pl.extend_from_slice(reg_addr.as_bytes());
        pl.extend_from_slice(&0u128.to_le_bytes());
        pl.extend_from_slice(&r103);
        pl
    };

    let exec_shielded_to = |target: Address,
                            payload: Vec<u8>,
                            disclosed_value: Option<u128>,
                            height: u64,
                            ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        let user_wallet = user_wallet.clone();
        async move {
            let fee = 5_000_000_000_000u128;
            let attached = disclosed_value.unwrap_or(0);
            let total_spend = fee + attached;
            let notes = node.list_notes(0, 1000).unwrap();
            let mut chosen = None;
            for rec in notes.iter().rev() {
                if let Some(n) = user_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    let nf = user_wallet.nullifier_for(&n);
                    if n.asset_id == NATIVE_FORT_ASSET_ID
                        && n.value >= total_spend
                        && !node.provider().has_nullifier(&nf).unwrap()
                    {
                        chosen = Some((rec.leaf_index, n, nf));
                        break;
                    }
                }
            }
            let (leaf_idx, spend_note, nf0) = chosen.expect("unspent caller note");
            let path0 = node
                .provider()
                .note_merkle_path(leaf_idx)
                .unwrap()
                .expect("merkle path");
            let anchor_root = path0.compute_root(&spend_note.commitment());
            let (change_note, enc_change) = EncryptedNote::seal(
                &user_wallet.payment_address(),
                spend_note.value - total_spend,
                NATIVE_FORT_ASSET_ID,
                b"chg",
            )
            .unwrap();
            let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
            let (dummy_w, dummy_nf) = user_wallet.dummy_spend().unwrap();
            let val_blinding = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(attached, &val_blinding);
            let caller_tag = user_wallet.derive_caller_tag(&target, None);
            let body = TxBody {
                chain_id: MARANAIA_CHAIN_ID,
                gas_limit: 5_000_000,
                gas_price: 1,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf0, dummy_nf],
                    output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                    encrypted_notes: vec![enc_change, enc_dummy],
                    fee,
                    attached_value_commitment: val_cm,
                    disclosed_value,
                    has_mode_b_deposit: false,
                    caller_tag,
                    target_contract: Some(target),
                    deploy_salt: None,
                    payload,
                    fee_sponsor: None,
                }),
            };
            let proto = node.active_protocol_params(height).protocol_version;
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
                .unwrap();
            let proof = StarkShieldedEngine::prove_for_protocol(
                &user_wallet,
                &[SpendWitness::real(spend_note, path0), dummy_w],
                &[change_note, dummy_note],
                attached,
                &val_blinding,
                None,
                &pub_inputs,
                proto,
            )
            .unwrap();
            let env = TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            };
            node.submit_tx(env.clone()).unwrap();
            let staged = node
                .build_block_proposal(0, ts, None, vec![])
                .await
                .unwrap();
            let rcpt_opt = staged.block.receipts.first().cloned();
            let comm_root = staged.block.header.committee_root;
            let profile = node.active_protocol_params(height).consensus_profile_digest();
            let signer = fort_crypto::LocalKeypairSigner::new(val_kp.clone());
            let vote = BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                comm_root,
                Some(profile),
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
            (rcpt_opt, env)
        }
    };

    let exec_shielded_call = |payload: Vec<u8>, height: u64, ts: u64| {
        let fut = exec_shielded_to(dao_addr, payload, None, height, ts);
        async move {
            let (rcpt_opt, _) = fut.await;
            let rcpt = rcpt_opt.expect("expected 1 receipt");
            assert_eq!(rcpt.status, "Success", "tx reverted: {rcpt:?}");
            rcpt
        }
    };

    let make_sponsored_tx = |target: Address, nonce: u64, payload: Vec<u8>, height: u64| {
        let mut body = TxBody {
            chain_id: MARANAIA_CHAIN_ID,
            gas_limit: 5_000_000,
            gas_price: 1,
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
                target_contract: Some(target),
                deploy_salt: None,
                payload,
                fee_sponsor: None,
            }),
        };
        let proto = node.active_protocol_params(height + 1).protocol_version;
        let digest = body
            .unsigned_sponsored_body_digest_for_protocol(proto)
            .unwrap();
        let auth = FeeSponsorAuth::sign(
            MARANAIA_CHAIN_ID,
            node.genesis_hash(),
            sponsor_id,
            nonce,
            5_000_000_000_000,
            height + 20,
            Some(target),
            &digest,
            &sponsor_kp,
        )
        .unwrap();
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.fee_sponsor = Some(auth);
        }
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(ShieldedProof {
                version: 3,
                stark_proof: vec![],
            }),
        }
    };

    let exec_sponsored_call = |nonce: u64, payload: Vec<u8>, height: u64, ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        let tx = make_sponsored_tx(dao_addr, nonce, payload, height);
        async move {
            node.submit_tx_unchecked_for_test(tx).unwrap();
            let staged = node
                .build_block_proposal(0, ts, None, vec![])
                .await
                .unwrap();
            assert_eq!(staged.block.receipts.len(), 1);
            let rcpt = staged.block.receipts[0].clone();
            let comm_root = staged.block.header.committee_root;
            let profile = node.active_protocol_params(height).consensus_profile_digest();
            let signer = fort_crypto::LocalKeypairSigner::new(val_kp.clone());
            let vote = BftVote::sign_with_signer(
                node.chain_id(),
                node.genesis_hash(),
                staged.block.header.protocol_version,
                comm_root,
                Some(profile),
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
            rcpt
        }
    };

    // Block 1 (`DAO-001` FORT103F): Bridge 4,000 FORT from contract custody into L1 sponsor budget!
    let fund1 = 4_000 * FORT;
    exec_shielded_call(build_fort103f_call(fund1), 1, base_ts).await;
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        fund1
    );
    let dao_meta = provider
        .get_sponsor_budget_meta(&sponsor_id)
        .unwrap()
        .expect("contract FORT103F must persist SponsorBudgetMeta");
    assert_eq!(dao_meta.funder_contract, Some(dao_addr));
    assert_eq!(dao_meta.target_contract, Some(dao_addr));
    assert_eq!(dao_meta.expires_at_ms, expires_ms);
    assert_eq!(
        provider.get_account(&dao_addr).unwrap().unwrap().balance,
        initial_custody - fund1
    );
    assert_eq!(
        node.supply_snapshot().total_contract_custody,
        initial_custody - fund1
    );
    assert_eq!(provider.get_supply_ext().unwrap().unspent_sponsor_budgets, fund1);

    // Block 2 (`DAO-001` Self-Sponsored FORT103F Overlay Merge):
    // Sponsored tx paid by `sponsor_id` tops up `sponsor_id` by ANOTHER 1,000 FORT via FORT103F!
    // MUST preserve the +1,000 FORT top-up AND deduct actual tx fee (never clobber with stale pre-tx budget!).
    let fund2 = 1_000 * FORT;
    let r2 = exec_sponsored_call(0, build_fort103f_call(fund2), 2, base_ts + 1_000).await;
    assert!(r2.success, "self-sponsored FORT103F top-up failed: {r2:?}");
    let fee2 = r2.base_fee_burned;
    assert!(fee2 > 0);
    let expected_after_b2 = fund1 + fund2 - fee2;
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        expected_after_b2,
        "DAO-001: self-sponsored FORT103F must merge overlay top-up instead of clobbering with stale pre-tx budget"
    );
    assert_eq!(
        node.supply_snapshot().total_contract_custody,
        initial_custody - fund1 - fund2
    );
    assert_eq!(
        provider.get_supply_ext().unwrap().unspent_sponsor_budgets,
        expected_after_b2
    );

    // Block 3 (`MONETARY-008` / `DAO-001` Top-Level FORT103F Theft Prevention):
    // Top-level EOA deposit into active contract-funded `sponsor_id` MUST REVERT (and [H-1]
    // automatically evicts the zero-gas reverting `disclosed_value > 0` tx from the proposal!).
    let mut eoa_topup_payload = Vec::with_capacity(112);
    eoa_topup_payload.extend_from_slice(b"FORT103F");
    eoa_topup_payload.extend_from_slice(&sponsor_id);
    eoa_topup_payload.extend_from_slice(&(5_000_000_000_000u128).to_le_bytes());
    eoa_topup_payload.extend_from_slice(&(100 * FORT).to_le_bytes());
    eoa_topup_payload.extend_from_slice(dao_addr.as_bytes());
    eoa_topup_payload.extend_from_slice(&expires_ms.to_le_bytes());
    let (r3_opt, r3_tx) =
        exec_shielded_to(reg_addr, eoa_topup_payload, Some(1 * FORT), 3, base_ts + 2_000).await;
    assert!(
        r3_opt.is_none(),
        "MONETARY-008 + [H-1]: reverting top-level FORT103F with disclosed_value > 0 must be evicted cleanly"
    );
    let (r3_direct, _) = fort_node::scheduler::execute_block_staged_with_policy(
        MARANAIA_CHAIN_ID,
        node.genesis_hash(),
        3,
        base_ts + 2_000,
        val_addr,
        &[r3_tx.clone()],
        provider.clone(),
        &FortVm::with_v16_defaults()
            .unwrap()
            .with_chain_context(MARANAIA_CHAIN_ID, node.genesis_hash()),
        &fort_node::LocalFeeMarket::default(),
        20_000_000,
        true,
        true,
        true,
        12_000,
        true,
        true,
        fort_node::scheduler::ProposerTipPolicy::V6Produce(None),
    )
    .await
    .unwrap();
    assert!(
        !r3_direct.receipts[0].success && r3_direct.receipts[0].status.contains("contract-funded"),
        "MONETARY-008: top-level FORT103F must reject active contract-funded budget, got: {:?}",
        r3_direct.receipts[0]
    );
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        expected_after_b2
    );

    // Block 4 (`DAO-001` Top-Level FORT103R on Contract-Funded Budget Blocked):
    let mut top_reclaim_dao = Vec::with_capacity(72);
    top_reclaim_dao.extend_from_slice(b"FORT103R");
    top_reclaim_dao.extend_from_slice(&sponsor_id);
    top_reclaim_dao.extend_from_slice(dao_addr.as_bytes());
    let (r4_opt, _) = exec_shielded_to(reg_addr, top_reclaim_dao, None, 4, base_ts + 3_000).await;
    let r4_bad_reclaim = r4_opt.expect("expected 1 receipt for top-level FORT103R");
    assert!(
        !r4_bad_reclaim.success && r4_bad_reclaim.status.contains("funder_contract"),
        "DAO-001: top-level FORT103R must reject contract-funded budgets, got: {r4_bad_reclaim:?}"
    );

    // Block 5 (`DAO-001` SponsorBudgetMeta target_contract enforcement in BOTH admission AND scheduler):
    let wrong_target_tx = make_sponsored_tx(other_contract, 1, vec![0xFF], 5);
    assert!(
        node.submit_tx(wrong_target_tx.clone()).is_err(),
        "DAO-001: validate_tx_for_admission must reject wrong-target sponsored tx"
    );
    node.submit_tx_unchecked_for_test(wrong_target_tx).unwrap();
    let staged_wt = node
        .build_block_proposal(0, base_ts + 4_000, None, vec![])
        .await
        .unwrap();
    assert_eq!(staged_wt.block.receipts.len(), 1);
    assert!(
        !staged_wt.block.receipts[0].success
            && staged_wt.block.receipts[0].status.contains("target_contract"),
        "DAO-001: scheduler must reject wrong-target sponsored tx, got: {:?}",
        staged_wt.block.receipts[0]
    );
    assert_eq!(staged_wt.block.receipts[0].base_fee_burned, 0);
    let vote_wt = BftVote::sign_with_signer(
        node.chain_id(),
        node.genesis_hash(),
        staged_wt.block.header.protocol_version,
        staged_wt.block.header.committee_root,
        Some(node.active_protocol_params(5).consensus_profile_digest()),
        5,
        0,
        BftVoteType::Commit,
        staged_wt.block.header.block_hash(),
        staged_wt.block.header.timestamp_ms,
        staged_wt.roots,
        staged_wt.manifest_hash,
        None,
        &fort_crypto::LocalKeypairSigner::new(val_kp.clone()),
    )
    .unwrap();
    node.commit_finalized_block(staged_wt, QuorumCertificate::from_votes(&[vote_wt]).unwrap())
        .await
        .unwrap();

    // Block 6 (`DAO-001` SponsorBudgetMeta Expiry Guard):
    // After `expires_ms`, any sponsored tx paid by `sponsor_id` MUST be rejected with 0 spend!
    let expired_ts = expires_ms + 1_000;
    let r6 = exec_sponsored_call(1, build_fort103r_call(), 6, expired_ts).await;
    assert!(
        !r6.success && r6.status.contains("expired"),
        "DAO-001: expired sponsor budget must reject sponsored tx, got: {r6:?}"
    );
    assert_eq!(r6.base_fee_burned, 0);
    let expected_reclaim = expected_after_b2;
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        expected_reclaim
    );

    // Block 6b (`DAO-001` Pass 2 P0-A): Even AFTER `expires_ms`, while `remaining_budget > 0`,
    // a top-level `FORT103F` WITH a valid ML-DSA-65 PoP from `sponsor_kp` MUST be rejected so
    // the sponsor keyholder cannot steal unspent DAO sponsorship funds before the DAO reclaims via `FORT103R`!
    {
        let fee = 5_000_000_000_000u128;
        let attached = 1 * FORT;
        let total_spend = fee + attached;
        let notes = node.list_notes(0, 1000).unwrap();
        let (leaf_idx, spend_note, nf0) = notes
            .iter()
            .rev()
            .find_map(|rec| {
                let n = user_wallet.try_open_note(&rec.commitment, &rec.encrypted_note)?;
                let nf = user_wallet.nullifier_for(&n);
                (n.asset_id == NATIVE_FORT_ASSET_ID
                    && n.value >= total_spend
                    && !node.provider().has_nullifier(&nf).unwrap())
                .then_some((rec.leaf_index, n, nf))
            })
            .expect("unspent caller note for P0-A takeover test");
        let path0 = node.provider().note_merkle_path(leaf_idx).unwrap().unwrap();
        let anchor_root = path0.compute_root(&spend_note.commitment());
        let (change_note, enc_change) = EncryptedNote::seal(
            &user_wallet.payment_address(),
            spend_note.value - total_spend,
            NATIVE_FORT_ASSET_ID,
            b"chg",
        )
        .unwrap();
        let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
        let (dummy_w, dummy_nf) = user_wallet.dummy_spend().unwrap();
        let val_blinding = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(attached, &val_blinding);
        let caller_tag = user_wallet.derive_caller_tag(&reg_addr, None);
        let takeover_pop_digest = compute_fip103_sponsor_pop_digest(
            MARANAIA_CHAIN_ID,
            &node.genesis_hash(),
            &sponsor_id,
            &caller_tag,
            5_000_000_000_000u128,
            100 * FORT,
            None,
        );
        let takeover_pop_sig = sponsor_kp.sign(&takeover_pop_digest).unwrap();
        let mut takeover_payload = Vec::new();
        takeover_payload.extend_from_slice(b"FORT103F");
        takeover_payload.extend_from_slice(&sponsor_id);
        takeover_payload.extend_from_slice(&(5_000_000_000_000u128).to_le_bytes());
        takeover_payload.extend_from_slice(&(100 * FORT).to_le_bytes());
        takeover_payload.extend_from_slice(&[0u8; 32]);
        takeover_payload.extend_from_slice(&0u64.to_le_bytes());
        takeover_payload.extend_from_slice(&(sponsor_kp.pubkey.len() as u16).to_le_bytes());
        takeover_payload.extend_from_slice(&sponsor_kp.pubkey);
        takeover_payload.extend_from_slice(&(takeover_pop_sig.len() as u16).to_le_bytes());
        takeover_payload.extend_from_slice(&takeover_pop_sig);
        let body = TxBody {
            chain_id: MARANAIA_CHAIN_ID,
            gas_limit: 5_000_000,
            gas_price: 1,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf0, dummy_nf],
                output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                encrypted_notes: vec![enc_change, enc_dummy],
                fee,
                attached_value_commitment: val_cm,
                disclosed_value: Some(attached),
                has_mode_b_deposit: false,
                caller_tag,
                target_contract: Some(reg_addr),
                deploy_salt: None,
                payload: takeover_payload,
                fee_sponsor: None,
            }),
        };
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            &user_wallet,
            &[SpendWitness::real(spend_note, path0), dummy_w],
            &[change_note, dummy_note],
            attached,
            &val_blinding,
            None,
            &pub_inputs,
            proto,
        )
        .unwrap();
        let takeover_tx = TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        };
        let (r6_takeover, _) = fort_node::scheduler::execute_block_staged_with_policy(
            MARANAIA_CHAIN_ID,
            node.genesis_hash(),
            7,
            expired_ts + 500,
            val_addr,
            &[takeover_tx],
            provider.clone(),
            &FortVm::with_v16_defaults()
                .unwrap()
                .with_chain_context(MARANAIA_CHAIN_ID, node.genesis_hash()),
            &fort_node::LocalFeeMarket::default(),
            20_000_000,
            true,
            true,
            true,
            12_000,
            true,
            true,
            fort_node::scheduler::ProposerTipPolicy::V6Produce(None),
        )
        .await
        .unwrap();
        assert!(
            !r6_takeover.receipts[0].success
                && r6_takeover.receipts[0].status.contains("contract-funded"),
            "DAO-001 P0-A: expired contract-funded budget with remaining_budget > 0 must block top-level FORT103F takeover even with valid PoP, got: {:?}",
            r6_takeover.receipts[0]
        );
    }
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        expected_reclaim
    );

    // Block 7 (`DAO-001` Contract FORT103R): Normal shielded tx reclaims exact unspent budget back into DAO custody!
    let r7 = exec_shielded_call(build_fort103r_call(), 7, expired_ts + 1_000).await;
    let reclaimed_out = u128::from_le_bytes(r7.output[..16].try_into().unwrap());
    assert_eq!(reclaimed_out, expected_reclaim);
    assert_eq!(
        provider.get_sponsor_budget(&sponsor_id).unwrap().unwrap().remaining_budget,
        0
    );
    assert_eq!(
        provider.get_account(&dao_addr).unwrap().unwrap().balance,
        initial_custody - fee2
    );
    assert_eq!(
        provider
            .get_custody_state(&dao_addr)
            .unwrap()
            .unwrap()
            .custody_balance,
        initial_custody - fee2
    );
    assert_eq!(
        node.supply_snapshot().total_contract_custody,
        initial_custody - fee2,
        "DAO-001: FORT103R must restore exact reclaimed amount to SupplySnapshot.total_contract_custody"
    );
    assert_eq!(
        provider.get_supply_ext().unwrap().unspent_sponsor_budgets,
        0
    );

    // Blocks 8-12 (`MONETARY-008` Top-Level PoP FORT103F + Top-Level FORT103R FIP-115 Custody Conservation):
    let eoa_sp_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let eoa_sp_id = FeeSponsorAuth::derive_sponsor_id(&eoa_sp_kp.pubkey);
    let eoa_admin_tag = user_wallet.derive_caller_tag(&reg_addr, None);
    let eoa_max_fee = 5_000_000_000_000u128;
    let eoa_max_epoch = 50 * FORT;
    let eoa_expires = expired_ts + 10 * DAY_MS;
    let pop_digest = compute_fip103_sponsor_pop_digest(
        MARANAIA_CHAIN_ID,
        &node.genesis_hash(),
        &eoa_sp_id,
        &eoa_admin_tag,
        eoa_max_fee,
        eoa_max_epoch,
        Some(dao_addr),
    );
    let pop_sig = eoa_sp_kp.sign(&pop_digest).unwrap();
    let mut eoa_fund_payload = Vec::new();
    eoa_fund_payload.extend_from_slice(b"FORT103F");
    eoa_fund_payload.extend_from_slice(&eoa_sp_id);
    eoa_fund_payload.extend_from_slice(&eoa_max_fee.to_le_bytes());
    eoa_fund_payload.extend_from_slice(&eoa_max_epoch.to_le_bytes());
    eoa_fund_payload.extend_from_slice(dao_addr.as_bytes());
    eoa_fund_payload.extend_from_slice(&eoa_expires.to_le_bytes());
    eoa_fund_payload.extend_from_slice(&(eoa_sp_kp.pubkey.len() as u16).to_le_bytes());
    eoa_fund_payload.extend_from_slice(&eoa_sp_kp.pubkey);
    eoa_fund_payload.extend_from_slice(&(pop_sig.len() as u16).to_le_bytes());
    eoa_fund_payload.extend_from_slice(&pop_sig);

    let eoa_deposit = 5 * FORT;
    let (r8_opt, _) = exec_shielded_to(
        reg_addr,
        eoa_fund_payload,
        Some(eoa_deposit),
        8,
        expired_ts + 2_000,
    )
    .await;
    let r8 = r8_opt.expect("expected 1 receipt for valid top-level PoP FORT103F");
    assert!(r8.success, "top-level PoP FORT103F failed: {r8:?}");
    let eoa_meta = provider
        .get_sponsor_budget_meta(&eoa_sp_id)
        .unwrap()
        .expect("MONETARY-008: top-level FORT103F must persist SponsorBudgetMeta");
    assert!(eoa_meta.pop_verified);
    assert_eq!(eoa_meta.admin_tag, Some(eoa_admin_tag));
    assert_eq!(eoa_meta.target_contract, Some(dao_addr));
    assert_eq!(eoa_meta.expires_at_ms, eoa_expires);

    let build_top_reclaim = |target: Address| {
        let mut p = Vec::with_capacity(72);
        p.extend_from_slice(b"FORT103R");
        p.extend_from_slice(&eoa_sp_id);
        p.extend_from_slice(target.as_bytes());
        p
    };
    // Reject attached value on top-level FORT103R (rejected at BOTH mempool admission AND scheduler!):
    let r9_tx = {
        let fee = 5_000_000_000_000u128;
        let attached = 1u128;
        let total_spend = fee + attached;
        let notes = node.list_notes(0, 1000).unwrap();
        let (leaf_idx, spend_note, nf0) = notes
            .iter()
            .rev()
            .find_map(|rec| {
                let n = user_wallet.try_open_note(&rec.commitment, &rec.encrypted_note)?;
                let nf = user_wallet.nullifier_for(&n);
                if n.asset_id == NATIVE_FORT_ASSET_ID
                    && n.value >= total_spend
                    && !node.provider().has_nullifier(&nf).unwrap()
                {
                    Some((rec.leaf_index, n, nf))
                } else {
                    None
                }
            })
            .expect("unspent caller note");
        let path0 = node.provider().note_merkle_path(leaf_idx).unwrap().unwrap();
        let anchor_root = path0.compute_root(&spend_note.commitment());
        let (change_note, enc_change) = EncryptedNote::seal(
            &user_wallet.payment_address(),
            spend_note.value - total_spend,
            NATIVE_FORT_ASSET_ID,
            b"chg",
        )
        .unwrap();
        let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
        let (dummy_w, dummy_nf) = user_wallet.dummy_spend().unwrap();
        let val_blinding = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(attached, &val_blinding);
        let caller_tag = user_wallet.derive_caller_tag(&reg_addr, None);
        let body = TxBody {
            chain_id: MARANAIA_CHAIN_ID,
            gas_limit: 5_000_000,
            gas_price: 1,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![nf0, dummy_nf],
                output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                encrypted_notes: vec![enc_change, enc_dummy],
                fee,
                attached_value_commitment: val_cm,
                disclosed_value: Some(attached),
                has_mode_b_deposit: false,
                caller_tag,
                target_contract: Some(reg_addr),
                deploy_salt: None,
                payload: build_top_reclaim(dao_addr),
                fee_sponsor: None,
            }),
        };
        let proto = node
            .active_protocol_params(node.latest_height() + 1)
            .protocol_version;
        let pub_inputs = body
            .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
            .unwrap();
        let proof = StarkShieldedEngine::prove_for_protocol(
            &user_wallet,
            &[SpendWitness::real(spend_note, path0), dummy_w],
            &[change_note, dummy_note],
            attached,
            &val_blinding,
            None,
            &pub_inputs,
            proto,
        )
        .unwrap();
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        }
    };
    let r9_admit_err = node.submit_tx(r9_tx.clone()).unwrap_err();
    assert!(
        format!("{r9_admit_err:#}").contains("must not attach value"),
        "MONETARY-008: mempool admission must reject FORT103R with attached value, got: {r9_admit_err:#}"
    );
    let (r9_direct, _) = fort_node::scheduler::execute_block_staged_with_policy(
        MARANAIA_CHAIN_ID,
        node.genesis_hash(),
        9,
        expired_ts + 3_000,
        val_addr,
        &[r9_tx],
        provider.clone(),
        &FortVm::with_v16_defaults()
            .unwrap()
            .with_chain_context(MARANAIA_CHAIN_ID, node.genesis_hash()),
        &fort_node::LocalFeeMarket::default(),
        20_000_000,
        true,
        true,
        true,
        12_000,
        true,
        true,
        fort_node::scheduler::ProposerTipPolicy::V6Produce(None),
    )
    .await
    .unwrap();
    assert!(
        !r9_direct.receipts[0].success && r9_direct.receipts[0].status.contains("must not attach value"),
        "MONETARY-008: top-level FORT103R must reject attached value, got: {:?}",
        r9_direct.receipts[0]
    );
    // Reject EOA target on top-level FORT103R:
    let (r10_opt, _) = exec_shielded_to(
        reg_addr,
        build_top_reclaim(eoa_addr),
        None,
        9,
        expired_ts + 4_000,
    )
    .await;
    let r10 = r10_opt.expect("expected 1 receipt for EOA target FORT103R");
    assert!(
        !r10.success && r10.status.contains("non-vesting FIP-115 contract"),
        "MONETARY-008: top-level FORT103R must reject EOA target, got: {r10:?}"
    );
    // Reject FIP-101 vesting target on top-level FORT103R:
    let (r11_opt, _) = exec_shielded_to(
        reg_addr,
        build_top_reclaim(vesting0_addr),
        None,
        10,
        expired_ts + 5_000,
    )
    .await;
    let r11 = r11_opt.expect("expected 1 receipt for vesting target FORT103R");
    assert!(
        !r11.success && r11.status.contains("non-vesting FIP-115 contract"),
        "MONETARY-008: top-level FORT103R must reject vesting target, got: {r11:?}"
    );
    // Valid top-level FORT103R into FIP-115 contract increments BOTH Account.balance AND ContractCustodyState!
    let (r12_opt, _) = exec_shielded_to(
        reg_addr,
        build_top_reclaim(dao_addr),
        None,
        11,
        expired_ts + 6_000,
    )
    .await;
    let r12 = r12_opt.expect("expected 1 receipt for valid top-level FORT103R");
    assert!(r12.success, "valid top-level FORT103R failed: {r12:?}");
    let acct_after = provider.get_account(&dao_addr).unwrap().unwrap();
    let custody_after = provider.get_custody_state(&dao_addr).unwrap().unwrap();
    assert_eq!(acct_after.balance, initial_custody - fee2 + eoa_deposit);
    assert_eq!(
        custody_after.custody_balance, acct_after.balance,
        "MONETARY-008: top-level FORT103R MUST keep Account.balance == ContractCustodyState.custody_balance!"
    );
    let ext_final = provider.get_supply_ext().unwrap();
    assert_eq!(
        ext_final.unspent_sponsor_budgets, 0,
        "DAO-001: FORT103R must debit SupplyStateExt.unspent_sponsor_budgets back to 0"
    );
    node.supply_snapshot()
        .verify_invariants_for_chain_with_ext(MARANAIA_CHAIN_ID, &ext_final)
        .unwrap();
}

#[tokio::test]
async fn mainnet_4134_atomic_dao_genesis_and_block1_sponsored_tx() {
    use fort_crypto::ShieldedProof;
    use fort_node::types::FeeSponsorAuth;
    use fort_state::StateProvider;

    const DAY_MS: u64 = 86_400_000;
    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MAINNET_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MAINNET_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults().unwrap();
    let node = FortNode::new(cfg, provider.clone(), vm);

    let caller_wallet = ShieldedWallet::generate().unwrap();
    let dao_expected = dao_treasury_address_for_chain(MAINNET_CHAIN_ID);
    let authority_tag =
        fort_state::treasury::default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID).unwrap();

    let boot_sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let boot_sponsor_id = FeeSponsorAuth::derive_sponsor_id(&boot_sponsor_kp.pubkey);
    let boot_amount = 100 * FORT;
    let genesis_ms = DEFAULT_MARANAIA_VESTING_GENESIS_MS;
    let boot_expires_ms = genesis_ms + 30 * DAY_MS;

    // 1. MONETARY-006 + Grok MONETARY-004 + Mainnet 7-day timelock Addendum:
    //    Atomic single-batch vesting + DAO proxy deploy + DAO init (with 7-day timelock!) + bootstrap sponsor!
    let (dao_addr, v_addrs, genesis_roots) = node
        .install_monetary_policy_genesis_with_bootstrap_sponsor(
            genesis_ms,
            VESTING_WASM,
            GRANTS_DAO_V095_WASM,
            authority_tag,
            boot_sponsor_id,
            boot_amount,
            5_000_000_000_000,
            100 * FORT,
            None,
            boot_expires_ms,
        )
        .await
        .expect("Mainnet 4134 atomic DAO genesis + 7-day timelock init must succeed");
    assert_eq!(dao_addr, dao_expected);
    assert_eq!(provider.state_roots().unwrap(), genesis_roots);

    // Verify initialized SupplySnapshot + SupplyStateExt survive atomic commit!
    // Block 0 automatically releases Role 0's 350K FORT into the shielded note tree,
    // prefunds Liquidity (500K) + Advisory (500K) + Investor (1M) pools in custody,
    // splits Role 3's 700K FORT Block-0 release into Bug Bounty (210K) + DAO Pool 3 (490K),
    // AND carves `boot_amount` out of Role 4 Pool 4's initial 10% release into the bootstrap sponsor budget.
    let grexie_init = fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT;
    let role3_init = fort_state::vesting::ROLE3_INITIAL_RELEASE_FORT;
    let pools_custody = fort_state::vesting::GREXIE_POOLS_TOTAL_CAP + role3_init;
    let snap0 = node.supply_snapshot();
    let ext0 = provider.get_supply_ext().unwrap();
    assert_eq!(snap0.genesis_initial_minted, 0);
    assert_eq!(snap0.grexie_treasury_emitted, grexie_init);
    assert_eq!(snap0.security_research_emitted, role3_init);
    assert_eq!(snap0.total_contract_custody, pools_custody);
    assert_eq!(snap0.sponsored_transactions_emitted, boot_amount);
    assert_eq!(snap0.total_emitted, grexie_init + role3_init + boot_amount);
    assert_eq!(
        snap0.issued_net_of_burns,
        grexie_init + role3_init + boot_amount
    );
    assert_eq!(ext0.unspent_sponsor_budgets, boot_amount);
    assert_eq!(ext0.testnet_genesis_liquid, 0);
    assert_eq!(provider.list_notes(0, 10).unwrap().len(), 1);
    snap0
        .verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &ext0)
        .expect("Mainnet 4134 genesis SupplySnapshot + SupplyStateExt invariants must hold");

    // 2. MONETARY-006: Liquid genesis minting MUST fail closed on Mainnet 4134!
    assert!(
        node.mint_genesis_shielded_note_deterministic(
            &caller_wallet.payment_address(),
            1 * FORT,
            b"forbidden-mainnet-mint",
            &[0x44; 32],
            [0x55; 32],
        )
        .is_err(),
        "MONETARY-006: Mainnet 4134 must reject liquid genesis minting"
    );

    // 3. Execute a real Block-1 sponsored tx on Mainnet 4134 calling permissionless `release()` on
    //    Pool 1 Ecosystem Vesting (`v_addrs[1]`) -> credits DAO custody + burns exact sponsor fee!
    let block1_ts = genesis_ms + 1_000;
    let release_sel = vec![0x21, 0xad, 0x03, 0x09];
    let mut body = TxBody {
        chain_id: MAINNET_CHAIN_ID,
        gas_limit: 2_000_000,
        gas_price: 1,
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
            target_contract: Some(v_addrs[1]),
            deploy_salt: None,
            payload: release_sel,
            fee_sponsor: None,
        }),
    };
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let digest = body
        .unsigned_sponsored_body_digest_for_protocol(proto)
        .unwrap();
    let auth = FeeSponsorAuth::sign(
        MAINNET_CHAIN_ID,
        node.genesis_hash(),
        boot_sponsor_id,
        0,
        5_000_000_000_000,
        20,
        Some(v_addrs[1]),
        &digest,
        &boot_sponsor_kp,
    )
    .unwrap();
    if let TxKind::Shielded(ref mut s) = body.kind {
        s.fee_sponsor = Some(auth);
    }
    node.submit_tx(TxEnvelope {
        body,
        witness: TxWitness::Shielded(ShieldedProof {
            version: 3,
            stark_proof: vec![],
        }),
    })
    .expect("Mainnet 4134 Block-1 bootstrap sponsored tx must pass mempool admission");

    let staged = node
        .build_block_proposal(0, block1_ts, None, vec![])
        .await
        .expect("Mainnet 4134 Block-1 proposal build must succeed");
    assert_eq!(staged.block.receipts.len(), 1);
    let rcpt = &staged.block.receipts[0];
    assert!(
        rcpt.success,
        "Mainnet 4134 Block-1 sponsored release() reverted: {rcpt:?}"
    );
    assert!(rcpt.base_fee_burned > 0);

    let vote = BftVote::sign_with_signer(
        MAINNET_CHAIN_ID,
        node.genesis_hash(),
        staged.block.header.protocol_version,
        staged.block.header.committee_root,
        Some(node.active_protocol_params(1).consensus_profile_digest()),
        1,
        0,
        BftVoteType::Commit,
        staged.block.header.block_hash(),
        staged.block.header.timestamp_ms,
        staged.roots,
        staged.manifest_hash,
        None,
        &fort_crypto::LocalKeypairSigner::new(val_kp.clone()),
    )
    .unwrap();
    let expected_state_root = staged.block.header.state_root;
    let fee1 = rcpt.base_fee_burned;
    node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
        .await
        .expect("Mainnet 4134 Block-1 commit must succeed");

    // Verify STORAGE-002 exact post-commit state_root parity + Mainnet FIP-104 + SupplyStateExt conservation!
    assert_eq!(
        provider.state_roots().unwrap().state_root,
        expected_state_root,
        "STORAGE-002: Mainnet 4134 Block-1 committed state_root must match header.state_root"
    );
    let snap1 = node.supply_snapshot();
    let ext1 = provider.get_supply_ext().unwrap();
    assert_eq!(ext1.unspent_sponsor_budgets, boot_amount - fee1);
    assert!(snap1.ecosystem_grants_emitted >= 1_500_000 * FORT);
    assert!(snap1.total_contract_custody >= 1_500_000 * FORT);
    snap1
        .verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &ext1)
        .expect("Mainnet 4134 Block-1 SupplySnapshot + SupplyStateExt invariants must hold");
}

#[tokio::test]
async fn fip116_grants_dao_auto_claims_vesting_transparently_without_manual_release() {
    use fort_state::StateProvider;

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MARANAIA_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v16_defaults().unwrap();
    let node = FortNode::new(cfg, provider.clone(), vm);

    let caller_wallet = ShieldedWallet::generate().unwrap();
    let dao_expected = dao_treasury_address_for_chain(MARANAIA_CHAIN_ID);
    let authority_tag = caller_wallet.derive_caller_tag(&dao_expected, None);

    let (dao_addr, v_addrs, _roots) = node
        .install_monetary_policy_genesis(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_WASM,
            authority_tag,
        )
        .await
        .unwrap();

    // Mint a caller gas note (NEVER call TreasuryVesting.release() manually!)
    let pay_addr = caller_wallet.payment_address();
    node.mint_genesis_shielded_note_deterministic(
        &pay_addr,
        100 * FORT,
        b"auto-vest-gas",
        &[0x31; 32],
        [0x42; 32],
    )
    .unwrap();

    // Before any proposal action, poolAvailable(1) in DAO is 0, while TreasuryVesting(1) has >= 1.5M claimable!
    let mut q_pool1 = fip4_sel("getPoolAccounting(u8)").to_vec();
    q_pool1.push(1u8);
    let pre_out = node
        .call_contract_readonly(dao_addr, [0u8; 32], q_pool1.clone())
        .await
        .unwrap();
    assert_eq!(u128::from_le_bytes(pre_out[0..16].try_into().unwrap()), 0);

    let exec_dao = |target: Address, payload: Vec<u8>, height: u64, ts: u64| {
        let node = node.clone();
        let val_kp = val_kp.clone();
        let caller_wallet = caller_wallet.clone();
        async move {
            let fee = 3_000_000_000_000u128;
            let notes = node.list_notes(0, 1000).unwrap();
            let mut chosen = None;
            for rec in notes.iter().rev() {
                if let Some(n) = caller_wallet.try_open_note(&rec.commitment, &rec.encrypted_note) {
                    let nf = caller_wallet.nullifier_for(&n);
                    if n.asset_id == NATIVE_FORT_ASSET_ID
                        && n.value >= fee
                        && !node.provider().has_nullifier(&nf).unwrap()
                    {
                        chosen = Some((rec.leaf_index, n, nf));
                        break;
                    }
                }
            }
            let (leaf_idx, spend_note, nf0) = chosen.expect("unspent caller note");
            let path0 = node
                .provider()
                .note_merkle_path(leaf_idx)
                .unwrap()
                .expect("merkle path");
            let anchor_root = path0.compute_root(&spend_note.commitment());
            let change_val = spend_note.value - fee;
            let (change_note, enc_change) = EncryptedNote::seal(
                &caller_wallet.payment_address(),
                change_val,
                NATIVE_FORT_ASSET_ID,
                b"change",
            )
            .unwrap();
            let (dummy_note, enc_dummy) = EncryptedNote::seal_decoy().unwrap();
            let (dummy_w, dummy_nf) = caller_wallet.dummy_spend().unwrap();
            let val_blinding = random_bytes::<32>().unwrap();
            let val_cm = compute_value_commitment(0, &val_blinding);
            let caller_tag = caller_wallet.derive_caller_tag(&target, None);
            let body = TxBody {
                chain_id: MARANAIA_CHAIN_ID,
                gas_limit: 2_500_000,
                gas_price: 1,
                read_set: vec![],
                write_set: vec![],
                kind: TxKind::Shielded(ShieldedTxBody {
                    anchor_root,
                    nullifiers: vec![nf0, dummy_nf],
                    output_commitments: vec![change_note.commitment(), dummy_note.commitment()],
                    encrypted_notes: vec![enc_change, enc_dummy],
                    fee,
                    attached_value_commitment: val_cm,
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                    caller_tag,
                    target_contract: Some(target),
                    deploy_salt: None,
                    payload,
                    fee_sponsor: None,
                }),
            };
            let proto = node.active_protocol_params(height).protocol_version;
            let pub_inputs = body
                .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
                .expect("public inputs");
            let proof = StarkShieldedEngine::prove_for_protocol(
                &caller_wallet,
                &[SpendWitness::real(spend_note, path0), dummy_w],
                &[change_note, dummy_note],
                0,
                &val_blinding,
                None,
                &pub_inputs,
                proto,
            )
            .unwrap();
            node.submit_tx(TxEnvelope {
                body,
                witness: TxWitness::Shielded(proof),
            })
            .unwrap();
            let staged = node.build_block_proposal(0, ts, None, vec![]).await.unwrap();
            assert_eq!(staged.block.receipts.len(), 1);
            assert!(
                staged.block.receipts[0].success,
                "tx at height {height} failed: {:?}",
                staged.block.receipts[0]
            );
            let comm_root = staged.block.header.committee_root;
            let profile = node.active_protocol_params(height).consensus_profile_digest();
            let signer = fort_crypto::LocalKeypairSigner::new(val_kp.clone());
            let vote = BftVote::sign_with_signer(
                MARANAIA_CHAIN_ID,
                node.genesis_hash(),
                staged.block.header.protocol_version,
                comm_root,
                Some(profile),
                height,
                0,
                BftVoteType::Commit,
                staged.block.header.block_hash(),
                staged.block.header.timestamp_ms,
                staged.roots,
                staged.manifest_hash,
                None,
                &signer,
            )
            .unwrap();
            node.commit_finalized_block(staged, QuorumCertificate::from_votes(&[vote]).unwrap())
                .await
                .unwrap();
        }
    };

    // 1. Register participant (authority)
    let ts1 = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 10_000;
    let mut reg_pl = fip4_sel("registerParticipant(string,string,bytes32,bytes32,bytes,bytes4)").to_vec();
    let handle = b"grexie";
    reg_pl.extend_from_slice(&(handle.len() as u16).to_le_bytes());
    reg_pl.extend_from_slice(handle);
    let uri = b"https://fortitude.grexie.com";
    reg_pl.extend_from_slice(&(uri.len() as u16).to_le_bytes());
    reg_pl.extend_from_slice(uri);
    reg_pl.extend_from_slice(&[0u8; 32]); // display = 0
    reg_pl.extend_from_slice(&pay_addr.spend_pk);
    reg_pl.extend_from_slice(&(pay_addr.viewing_ek.len() as u16).to_le_bytes());
    reg_pl.extend_from_slice(&pay_addr.viewing_ek);
    let mut cksum_pre = Vec::with_capacity(15 + 1 + 32 + pay_addr.viewing_ek.len());
    cksum_pre.extend_from_slice(b"fort:forts3:v1:");
    cksum_pre.push(pay_addr.kem_alg as u8);
    cksum_pre.extend_from_slice(&pay_addr.spend_pk);
    cksum_pre.extend_from_slice(&pay_addr.viewing_ek);
    let cksum = sha3_256(&cksum_pre);
    reg_pl.extend_from_slice(&cksum[..4]);
    exec_dao(dao_addr, reg_pl, 1, ts1).await;

    // 2. Submit a Pool 1 proposal for 10,000 FORT — WITHOUT EVER calling TreasuryVesting.release()!
    let ts2 = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 20_000;
    let mut sub_pl = fip4_sel("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)").to_vec();
    sub_pl.push(1u8); // pool 1
    let title = b"Auto-Claim Vesting Test Grant";
    sub_pl.extend_from_slice(&(title.len() as u16).to_le_bytes());
    sub_pl.extend_from_slice(title);
    let spec = b"https://github.com/grexie/fortitude";
    sub_pl.extend_from_slice(&(spec.len() as u16).to_le_bytes());
    sub_pl.extend_from_slice(spec);
    sub_pl.extend_from_slice(&sha3_256(b"spec-hash"));
    let req_amt = 10_000 * FORT;
    sub_pl.extend_from_slice(&req_amt.to_le_bytes());
    sub_pl.extend_from_slice(&2000u16.to_le_bytes()); // 20% upfront
    sub_pl.extend_from_slice(&0u64.to_le_bytes()); // 0 cliff
    sub_pl.extend_from_slice(&(30 * 86_400_000u64).to_le_bytes()); // 30d vest
    sub_pl.push(2u8); // 2 milestones
    sub_pl.extend_from_slice(&[0u8; 32]); // sponsored contract = 0
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    sub_pl.extend_from_slice(&0u128.to_le_bytes());
    exec_dao(dao_addr, sub_pl, 2, ts2).await;

    // Pool 1 should ALREADY have transparently pulled >= 1.5M FORT at submitProposal!
    let post_sub_out = node
        .call_contract_readonly(dao_addr, [0u8; 32], q_pool1.clone())
        .await
        .unwrap();
    let avail_after_sub = u128::from_le_bytes(post_sub_out[0..16].try_into().unwrap());
    let expected_vested_t2 =
        fort_state::vesting::vested(1, DEFAULT_MARANAIA_VESTING_GENESIS_MS, ts2).unwrap();
    assert_eq!(
        avail_after_sub, expected_vested_t2,
        "submitProposal must transparently pull exact accrued Pool 1 vesting"
    );
    let snap2 = node.supply_snapshot();
    snap2
        .verify_invariants_for_chain_with_ext(MARANAIA_CHAIN_ID, &provider.get_supply_ext().unwrap())
        .unwrap();
    assert_eq!(snap2.ecosystem_grants_emitted, expected_vested_t2);
    assert_eq!(
        snap2.total_contract_custody,
        expected_vested_t2 + fort_state::vesting::GREXIE_POOLS_TOTAL_CAP
    );

    // 3. Advance 30 days so additional linear vesting accrues, then award Proposal #1 ->
    //    _award() MUST pull the newly accrued 30-day vesting AND award 10,000 FORT in ONE tx!
    let ts3 = DEFAULT_MARANAIA_VESTING_GENESIS_MS + 30 * 86_400_000;
    let mut aw_pl = fip4_sel("authorityAwardGrant(u64)").to_vec();
    aw_pl.extend_from_slice(&1u64.to_le_bytes());
    exec_dao(dao_addr, aw_pl, 3, ts3).await;

    let expected_vested_t3 =
        fort_state::vesting::vested(1, DEFAULT_MARANAIA_VESTING_GENESIS_MS, ts3).unwrap();
    assert!(expected_vested_t3 > expected_vested_t2 + 50_000 * FORT);
    let post_aw_out = node
        .call_contract_readonly(dao_addr, [0u8; 32], q_pool1.clone())
        .await
        .unwrap();
    let avail_after_aw = u128::from_le_bytes(post_aw_out[0..16].try_into().unwrap());
    let alloc_after_aw = u128::from_le_bytes(post_aw_out[16..32].try_into().unwrap());
    assert_eq!(alloc_after_aw, req_amt);
    assert_eq!(
        avail_after_aw,
        expected_vested_t3 - req_amt,
        "authorityAwardGrant must pull newly accrued vesting and debit exact grant allocation"
    );
    let snap3 = node.supply_snapshot();
    snap3
        .verify_invariants_for_chain_with_ext(MARANAIA_CHAIN_ID, &provider.get_supply_ext().unwrap())
        .unwrap();
    assert_eq!(snap3.ecosystem_grants_emitted, expected_vested_t3);
    assert_eq!(
        snap3.total_contract_custody,
        expected_vested_t3 + fort_state::vesting::GREXIE_POOLS_TOTAL_CAP
    );

    // 4. Subsequent manual TreasuryVesting(1).claimable() at the SAME timestamp MUST be 0 (no double-claim)!
    let claimable_out = node
        .call_contract_readonly(v_addrs[1], [0u8; 32], vec![0x30, 0x79, 0x26, 0x62])
        .await
        .unwrap();
    assert_eq!(
        u128::from_le_bytes(claimable_out[0..16].try_into().unwrap()),
        0,
        "TreasuryVesting(1).claimable() must be 0 after DAO auto-claim (no double release)"
    );
    assert_eq!(
        provider.get_account(&v_addrs[1]).unwrap().unwrap().balance,
        15_000_000 * FORT - expected_vested_t3
    );
}

#[tokio::test]
async fn fip101_mainnet_block0_auto_releases_grexie_treasury_initial_tranche_with_zero_premine() {
    use fort_state::{vesting::ROLE0_INITIAL_RELEASE_FORT, StateProvider};
    const GRANTS_DAO_V090_WASM: &[u8] =
        include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val_addr = val_kp.address();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MAINNET_CHAIN_ID;
    cfg.genesis_hash = fort_node::types::default_genesis_hash(MAINNET_CHAIN_ID);
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_addr];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults().unwrap();
    let node = FortNode::new(cfg, provider.clone(), vm);

    let dao_expected = dao_treasury_address_for_chain(MAINNET_CHAIN_ID);
    let authority_tag =
        fort_state::treasury::default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID).unwrap();
    let genesis_ms = DEFAULT_MARANAIA_VESTING_GENESIS_MS;

    // 0. Mainnet 4134 MUST reject non-pinned authority tag (`[CRITICAL-2]`) AND legacy V16 raw-DAO path!
    assert!(
        node.install_monetary_policy_genesis(
            genesis_ms,
            VESTING_WASM,
            GRANTS_DAO_V090_WASM,
            [0xEEu8; 32],
        )
        .await
        .is_err(),
        "CRITICAL-2: Mainnet 4134 must reject non-pinned Grants DAO authority tag"
    );
    {
        let mut legacy_cfg = NodeConfig::devnet_default().unwrap();
        legacy_cfg.chain_id = MAINNET_CHAIN_ID;
        legacy_cfg.genesis_hash = fort_node::types::default_genesis_hash(MAINNET_CHAIN_ID);
        legacy_cfg.validator_key = val_kp.clone();
        legacy_cfg.trusted_validators = vec![val_addr];
        legacy_cfg.protocol_schedule = ProtocolSchedule::v16_089_genesis();
        let legacy_node = FortNode::new(
            legacy_cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_v16_defaults().unwrap(),
        );
        assert!(
            legacy_node
                .install_monetary_policy_genesis(
                    genesis_ms,
                    VESTING_WASM,
                    GRANTS_DAO_WASM,
                    authority_tag,
                )
                .await
                .is_err(),
            "Mainnet 4134 must hard-block the legacy V16 raw-DAO genesis path"
        );
    }

    // 1. Standard Mainnet 4134 genesis install (ZERO testnet liquid premine, ZERO bootstrap sponsor):
    //    Role 0's 350,000 FORT genesis release MUST be automatically released at Block 0 into the shielded note tree!
    let (_dao_addr, v_addrs, _roots) = node
        .install_monetary_policy_genesis(
            genesis_ms,
            VESTING_WASM,
            GRANTS_DAO_V095_WASM,
            authority_tag,
        )
        .await
        .expect("Mainnet 4134 genesis must succeed");

    // Verify exact Role 0 contract state: 7.65M remaining balance, 350K RELEASED,
    // plus physically ring-fenced Liquidity (500K), Advisory (500K), and Investor (1M) pools in custody!
    let role0_acct = provider.get_account(&v_addrs[0]).unwrap().unwrap();
    assert_eq!(role0_acct.balance, 7_650_000 * FORT);
    let liq_addr = fort_state::treasury::liquidity_pool_address_for_chain(MAINNET_CHAIN_ID);
    let adv_addr = fort_state::treasury::advisory_pool_address_for_chain(MAINNET_CHAIN_ID);
    let inv_addr = fort_state::treasury::investor_pool_address_for_chain(MAINNET_CHAIN_ID);
    assert_eq!(
        liq_addr.to_bech32m(),
        "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe"
    );
    assert_eq!(
        provider.get_custody_state(&liq_addr).unwrap().unwrap().custody_balance,
        fort_state::vesting::LIQUIDITY_POOL_CAP
    );
    assert_eq!(
        provider.get_custody_state(&adv_addr).unwrap().unwrap().custody_balance,
        fort_state::vesting::ADVISORY_POOL_CAP
    );
    assert_eq!(
        provider.get_custody_state(&inv_addr).unwrap().unwrap().custody_balance,
        fort_state::vesting::INVESTOR_POOL_CAP
    );
    let released_raw = provider
        .get_storage(&v_addrs[0], fort_state::vesting::RELEASED)
        .unwrap()
        .expect("Role 0 RELEASED storage must be set");
    assert_eq!(
        u128::from_le_bytes(released_raw.try_into().unwrap()),
        ROLE0_INITIAL_RELEASE_FORT
    );

    // Commit Block 1 at exact `genesis_ms` and verify BOTH:
    // - `BlockEvent.timestamp_ms` carries the exact consensus timestamp
    // - `Role 0 claimable()` at `T = genesis_ms` is 0 (cannot double-release the 1M genesis tranche!)
    let mut rx = node.subscribe_blocks();
    let staged1 = node
        .build_block_proposal(0, genesis_ms, None, vec![])
        .await
        .expect("Mainnet 4134 Block-1 empty proposal at genesis_ms");
    let comm_root = staged1.block.header.committee_root;
    let profile = node.active_protocol_params(1).consensus_profile_digest();
    let signer = fort_crypto::LocalKeypairSigner::new(val_kp.clone());
    let vote1 = BftVote::sign_with_signer(
        MAINNET_CHAIN_ID,
        node.genesis_hash(),
        staged1.block.header.protocol_version,
        comm_root,
        Some(profile),
        1,
        0,
        BftVoteType::Commit,
        staged1.block.header.block_hash(),
        staged1.block.header.timestamp_ms,
        staged1.roots,
        staged1.manifest_hash,
        None,
        &signer,
    )
    .unwrap();
    node.commit_finalized_block(staged1, QuorumCertificate::from_votes(&[vote1]).unwrap())
        .await
        .expect("Mainnet 4134 Block-1 commit must succeed");
    let ev1 = rx.try_recv().expect("Block 1 BlockEvent must be broadcast");
    assert_eq!(ev1.height, 1);
    assert_eq!(ev1.timestamp_ms, genesis_ms);

    let claimable_at_genesis = node
        .call_contract_readonly(v_addrs[0], [0u8; 32], vec![0x30, 0x79, 0x26, 0x62])
        .await
        .unwrap();
    assert_eq!(
        u128::from_le_bytes(claimable_at_genesis[0..16].try_into().unwrap()),
        0,
        "Role 0 claimable() at genesis_ms must be 0 so the 1M tranche can never be double-released"
    );

    // Verify leaf 0 exists in the genesis note tree & supply snapshot reflects exact 1M Grexie emission
    let notes0 = node.list_notes(0, 10).unwrap();
    assert_eq!(notes0.len(), 1);
    assert_eq!(notes0[0].leaf_index, 0);

    let snap0 = node.supply_snapshot();
    let ext0 = provider.get_supply_ext().unwrap();
    let role3_init = fort_state::vesting::ROLE3_INITIAL_RELEASE_FORT;
    assert_eq!(snap0.genesis_initial_minted, 0);
    assert_eq!(
        snap0.grexie_treasury_emitted,
        fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT
    );
    assert_eq!(snap0.security_research_emitted, role3_init);
    assert_eq!(
        snap0.total_contract_custody,
        fort_state::vesting::GREXIE_POOLS_TOTAL_CAP + role3_init
    );
    assert_eq!(
        snap0.total_emitted,
        fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT + role3_init
    );
    assert_eq!(
        snap0.issued_net_of_burns,
        fort_state::vesting::GREXIE_GENESIS_EMITTED_FORT + role3_init
    );
    assert_eq!(ext0.testnet_genesis_liquid, 0);
    snap0
        .verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &ext0)
        .expect("Mainnet 4134 Block-0 conservation invariants must hold");

    // 2. Also prove with a controlled synthetic Grexie wallet that the Block-0 deterministic note
    //    decrypts cleanly to 1,000,000 FORT with memo `fip101:genesis:grexie_treasury` and is
    //    immediately spendable on Block 1 with zero faucet and zero bootstrap sponsor!
    let synthetic_grexie = ShieldedWallet::generate().unwrap();
    let active_vm = FortVm::with_v16_defaults().unwrap();
    let prep_vest = active_vm.prepare_contract(VESTING_WASM).unwrap();
    let synth_batch = fort_state::treasury::vesting_genesis_dao_v2(
        MAINNET_CHAIN_ID,
        genesis_ms,
        &prep_vest.component_bytes,
        prep_vest.code_hash,
        &synthetic_grexie.payment_address(),
        dao_expected,
    )
    .unwrap();
    assert_eq!(synth_batch.new_notes.len(), 1);
    let (cm, enc) = &synth_batch.new_notes[0];
    let opened = synthetic_grexie
        .try_open_note(cm, enc)
        .expect("Grexie wallet must decrypt the Block-0 automatic genesis note");
    assert_eq!(opened.value, ROLE0_INITIAL_RELEASE_FORT);
    assert_eq!(opened.asset_id, NATIVE_FORT_ASSET_ID);
    assert!(opened.memo.starts_with(b"fip101:genesis:grexie_treasury"));
}

#[tokio::test]
async fn v094_maranaia_genesis_doc_proxy_and_verifier_ids() {
    use fort_state::StateProvider;
    const GRANTS_DAO_V090_WASM: &[u8] =
        include_bytes!("../../../contracts/FortitudeGrantsDAO.v090.wasm");

    let genesis_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/genesis/maranaia-v0.9.4.json");
    let raw = std::fs::read_to_string(&genesis_path).unwrap();
    let doc: fort_node::types::GenesisDocument = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc.chain_id, MARANAIA_CHAIN_ID);
    assert_eq!(doc.initial_protocol_version, 17);
    assert_eq!(doc.vesting_genesis_ms, DEFAULT_MARANAIA_VESTING_GENESIS_MS);
    assert_eq!(doc.initial_validators.len(), 4);

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = doc.canonical_hash();
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v17_090_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v17_defaults()
        .unwrap()
        .with_chain_context(MARANAIA_CHAIN_ID, doc.canonical_hash());
    let node = FortNode::new(cfg, provider.clone(), vm);

    let authority_tag =
        fort_state::treasury::default_grants_dao_authority_tag_for_chain(MARANAIA_CHAIN_ID)
            .unwrap();
    let (dao_addr, _v_addrs, alloc_roots, final_roots) = node
        .install_monetary_policy_genesis_checked(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_V090_WASM,
            authority_tag,
            None,
        )
        .await
        .unwrap();

    let dao_impl_addr =
        fort_state::treasury::dao_implementation_address_for_chain(MARANAIA_CHAIN_ID);
    assert_eq!(
        dao_impl_addr.to_bech32m(),
        "fort1rfxt8h372nyfnrt8r80hx9r2t24qhvtjxmst2f5zzm8l0muzx8wq860xnh"
    );
    assert_eq!(
        fort_state::treasury::dao_implementation_address_for_chain(MAINNET_CHAIN_ID).to_bech32m(),
        "fort15ku2msl3yy6dyt2735ncq5jenc973fdc22pmru4jzplkutfx9vxqxaes09"
    );
    assert_ne!(
        alloc_roots.state_root,
        [0u8; 32],
        "V17+ DaoUpgradeProxy + 3 Grexie pools genesis must produce non-zero allocations_root"
    );
    assert_eq!(
        hex::encode(doc.canonical_hash()),
        "9052935d74fd616017059ba7fc7b0806faef44e462da5f7f3a28db51668460ec"
    );
    assert_ne!(
        final_roots.state_root, alloc_roots.state_root,
        "Stage 3 initWithGenesis binding must seal doc.canonical_hash() into Block-0 proxy state"
    );

    // Verify Block-0 FortitudeLiquidityPool (500K, FIP-119), GrexieAdvisoryPool (500K, 0d Maranaia
    // cliff, 4y term, revocable=true), and GrexieInvestorPool (1M, 0d Maranaia cliff, 180d term,
    // revocable=false) via poolInfo()!
    let liq_addr = fort_state::treasury::liquidity_pool_address_for_chain(MARANAIA_CHAIN_ID);
    let adv_addr = fort_state::treasury::advisory_pool_address_for_chain(MARANAIA_CHAIN_ID);
    let inv_addr = fort_state::treasury::investor_pool_address_for_chain(MARANAIA_CHAIN_ID);
    assert_eq!(
        liq_addr.to_bech32m(),
        "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh"
    );
    assert_eq!(
        adv_addr.to_bech32m(),
        "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g"
    );
    assert_eq!(
        inv_addr.to_bech32m(),
        "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu"
    );
    let liq_issuer_raw =
        fort_state::treasury::default_liquidity_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID).unwrap();
    let liq_issuer_t40 = fort_crypto::derive_tag40(liq_issuer_raw, MARANAIA_CHAIN_ID, liq_addr);
    // FortitudeLiquidityPool.poolInfo() -> (u64, bytes32, tag40, uint128, uint128, uint128, uint128, uint128, uint128, u64)
    // Layout: 8 + 32 + 40 + 6*16 + 8 = 184 bytes
    let liq_info = node
        .call_contract_readonly(liq_addr, [0u8; 32], fip4_sel("poolInfo()").to_vec())
        .await
        .unwrap();
    assert_eq!(liq_info.len(), 184, "FortitudeLiquidityPool poolInfo() length mismatch");
    assert_eq!(u64::from_le_bytes(liq_info[0..8].try_into().unwrap()), MARANAIA_CHAIN_ID);
    assert_eq!(&liq_info[8..40], &doc.canonical_hash());
    assert_eq!(&liq_info[40..80], &liq_issuer_t40);
    assert_eq!(u128::from_le_bytes(liq_info[80..96].try_into().unwrap()), 500_000 * FORT);
    assert_eq!(u128::from_le_bytes(liq_info[96..112].try_into().unwrap()), 500_000 * FORT);
    assert_eq!(u128::from_le_bytes(liq_info[112..128].try_into().unwrap()), 0);
    assert_eq!(u128::from_le_bytes(liq_info[128..144].try_into().unwrap()), 0);
    assert_eq!(u128::from_le_bytes(liq_info[144..160].try_into().unwrap()), 0);
    assert_eq!(u128::from_le_bytes(liq_info[160..176].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(liq_info[176..184].try_into().unwrap()), 0);
    let liq_custody = provider.get_custody_state(&liq_addr).unwrap().unwrap();
    assert_eq!(liq_custody.custody_balance, 500_000 * FORT);
    assert_eq!(liq_custody.reserved_total, 0);
    let adv_admin_raw =
        fort_state::treasury::default_advisory_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID).unwrap();
    let inv_admin_raw =
        fort_state::treasury::default_investor_pool_admin_tag_for_chain(MARANAIA_CHAIN_ID).unwrap();
    let adv_admin_t40 = fort_crypto::derive_tag40(adv_admin_raw, MARANAIA_CHAIN_ID, adv_addr);
    let inv_admin_t40 = fort_crypto::derive_tag40(inv_admin_raw, MARANAIA_CHAIN_ID, inv_addr);

    for (pool_name, pool_addr, expected_admin_t40, expected_cap, expected_term, expected_rev) in [
        (
            "GrexieAdvisoryPool",
            adv_addr,
            adv_admin_t40,
            500_000 * FORT,
            fort_state::vesting::TERM_MS_4Y,
            true,
        ),
        (
            "GrexieInvestorPool",
            inv_addr,
            inv_admin_t40,
            1_000_000 * FORT,
            fort_state::vesting::TERM_MS_180D,
            false,
        ),
    ] {
        // poolInfo() -> (u64, bytes32, tag40, tag40, uint128, u64, u64, bool, uint128, uint128, u64)
        // Layout: 8 + 32 + 40 + 40 + 16 + 8 + 8 + 1 + 16 + 16 + 8 = 193 bytes
        let info = node
            .call_contract_readonly(pool_addr, [0u8; 32], fip4_sel("poolInfo()").to_vec())
            .await
            .unwrap();
        assert_eq!(info.len(), 193, "{pool_name} poolInfo() length mismatch");
        assert_eq!(
            u64::from_le_bytes(info[0..8].try_into().unwrap()),
            MARANAIA_CHAIN_ID,
            "{pool_name} chainId"
        );
        assert_eq!(&info[8..40], &doc.canonical_hash(), "{pool_name} genesisHash");
        assert_eq!(&info[40..80], &expected_admin_t40, "{pool_name} admin tag40");
        assert_eq!(&info[80..120], &[0u8; 40], "{pool_name} pendingAdmin tag40");
        assert_eq!(
            u128::from_le_bytes(info[120..136].try_into().unwrap()),
            expected_cap,
            "{pool_name} poolCap"
        );
        assert_eq!(
            u64::from_le_bytes(info[136..144].try_into().unwrap()),
            0,
            "{pool_name} Maranaia cliffMs must be 0"
        );
        assert_eq!(
            u64::from_le_bytes(info[144..152].try_into().unwrap()),
            expected_term,
            "{pool_name} termMs"
        );
        assert_eq!(info[152] != 0, expected_rev, "{pool_name} revocable");
        assert_eq!(
            u128::from_le_bytes(info[153..169].try_into().unwrap()),
            0,
            "{pool_name} totalAllocated"
        );
        assert_eq!(
            u128::from_le_bytes(info[169..185].try_into().unwrap()),
            0,
            "{pool_name} totalClaimed"
        );
        assert_eq!(
            u64::from_le_bytes(info[185..193].try_into().unwrap()),
            0,
            "{pool_name} grantCount"
        );
        // Verify host-enforced FIP-115 custody balance equals poolCap
        let custody = provider.get_custody_state(&pool_addr).unwrap().unwrap();
        assert_eq!(custody.custody_balance, expected_cap, "{pool_name} custody_balance");
        assert_eq!(custody.reserved_total, 0, "{pool_name} reserved_total");
    }

    // Verify supply conservation at Block 0: total_contract_custody = 2.0M (500K Liquidity + 500K Advisory + 1M Investor),
    // grexie_treasury_emitted = 2.35M (350K Dev + 2.0M pools)
    let snap = node.supply_snapshot();
    assert_eq!(snap.total_contract_custody, 2_000_000 * FORT);
    assert_eq!(snap.grexie_treasury_emitted, 2_350_000 * FORT);

    // Verify Block-0 FIP-1967 proxy storage slots and self-governed admin binding (`FIP-116` §6.2)
    assert_eq!(
        provider
            .get_storage(&dao_addr, &fort_crypto::FIP1967_IMPLEMENTATION_SLOT)
            .unwrap()
            .as_deref(),
        Some(dao_impl_addr.as_bytes().as_slice()),
        "dao_addr FIP1967_IMPLEMENTATION_SLOT must point to dao_impl_addr"
    );
    assert_eq!(
        provider
            .get_storage(&dao_addr, &fort_crypto::FIP1967_ADMIN_SLOT)
            .unwrap()
            .as_deref(),
        Some(dao_addr.as_bytes().as_slice()),
        "dao_addr FIP1967_ADMIN_SLOT must be self-governed (bound to dao_addr)"
    );
    assert!(
        provider
            .get_storage(&dao_addr, &fort_crypto::FIP1967_FROZEN_SLOT)
            .unwrap()
            .map(|b| b.iter().all(|&x| x == 0))
            .unwrap_or(true),
        "dao_addr FIP1967_FROZEN_SLOT must start unfrozen"
    );

    // Verify delegated views work through DaoUpgradeProxy & genesisHash matches doc.canonical_hash()
    let gh = node
        .call_contract_readonly(dao_addr, [0u8; 32], fip4_sel("genesisHash()").to_vec())
        .await
        .unwrap();
    assert_eq!(gh.as_slice(), &doc.canonical_hash());
    let impl_view = node
        .call_contract_readonly(dao_addr, [0u8; 32], fip4_sel("implementation()").to_vec())
        .await
        .unwrap();
    assert_eq!(impl_view.as_slice(), dao_impl_addr.as_bytes());

    // Bare implementation proxiableUUID() returns FIP1967_IMPLEMENTATION_SLOT; delegated proxiableUUID() REVERTS!
    let uuid_direct = node
        .call_contract_readonly(dao_impl_addr, [0u8; 32], fip4_sel("proxiableUUID()").to_vec())
        .await
        .unwrap();
    assert_eq!(uuid_direct.as_slice(), &fort_crypto::FIP1967_IMPLEMENTATION_SLOT);
    assert!(
        node.call_contract_readonly(dao_addr, [0u8; 32], fip4_sel("proxiableUUID()").to_vec())
            .await
            .is_err(),
        "delegated dao_addr.proxiableUUID() MUST revert via notDelegated"
    );

    let leaf_v16 = fort_crypto::koala_leaf_verifier_id_for_protocol(16);
    let leaf_v17 = fort_crypto::koala_leaf_verifier_id_for_protocol(17);
    assert_eq!(
        hex::encode(leaf_v16),
        "4e1c8d81a1e2bca57c292b146f56ec4e57e3454b49bf7832f3e13890057aa728"
    );
    assert_eq!(leaf_v17, fort_crypto::koala_leaf_verifier_id());
    assert_ne!(leaf_v17, leaf_v16);

    let batch1024_v16 = fort_crypto::embedded_koala_verifier_id_for_protocol(
        4314,
        fort_crypto::BatchTreeShape::Batch1024,
        16,
    )
    .unwrap();
    let batch1024_v17 = fort_crypto::embedded_koala_verifier_id_for_protocol(
        4314,
        fort_crypto::BatchTreeShape::Batch1024,
        17,
    )
    .unwrap();
    assert_eq!(
        hex::encode(batch1024_v16),
        "69855021a0f58cffeaa7842c7f27d7a98c2ec6346621a6cae65b4407b35d895e"
    );
    assert_eq!(
        batch1024_v17,
        fort_crypto::embedded_koala_verifier_id(4314, fort_crypto::BatchTreeShape::Batch1024)
            .unwrap()
    );
    assert_ne!(batch1024_v17, batch1024_v16);

    let compact2_v16 = fort_crypto::embedded_koala_verifier_id_for_protocol(
        4314,
        fort_crypto::BatchTreeShape::Compact2,
        16,
    )
    .unwrap();
    let compact2_v17 = fort_crypto::embedded_koala_verifier_id_for_protocol(
        4314,
        fort_crypto::BatchTreeShape::Compact2,
        17,
    )
    .unwrap();
    assert_eq!(
        hex::encode(compact2_v16),
        "c8d55e971a2d8261d1be673ffabdb5719284a767cb93c375b6c1e13cc982c3af"
    );
    assert_eq!(
        compact2_v17,
        fort_crypto::embedded_koala_verifier_id(4314, fort_crypto::BatchTreeShape::Compact2)
            .unwrap()
    );
    assert_ne!(compact2_v17, compact2_v16);
    assert_eq!(
        hex::encode(fort_crypto::koala_storage_seal_verifier_id_for_protocol(16)),
        "b0573a2d35ca24178e6884787dddc943a8344b471452204dbb1ab43aa4262321"
    );
    assert_eq!(
        fort_crypto::koala_storage_seal_verifier_id(),
        fort_crypto::koala_storage_seal_verifier_id_for_protocol(17)
    );
    assert_ne!(
        fort_crypto::koala_storage_seal_verifier_id_for_protocol(17),
        fort_crypto::koala_storage_seal_verifier_id_for_protocol(16)
    );
    assert_eq!(
        hex::encode(fort_crypto::koala_sdr_seal_verifier_id_for_protocol(16)),
        "2f6bff20ec8b277aab9b24f061a1f0d538c2410d9b67a773ccf7e0f1580b5af4"
    );
    assert_eq!(
        fort_crypto::koala_sdr_seal_verifier_id(),
        fort_crypto::koala_sdr_seal_verifier_id_for_protocol(17)
    );
    assert_ne!(
        fort_crypto::koala_sdr_seal_verifier_id_for_protocol(17),
        fort_crypto::koala_sdr_seal_verifier_id_for_protocol(16)
    );
}

#[tokio::test]
async fn v095_maranaia_and_mainnet_v18_genesis_installer_and_g1_bootstrap_verification() {
    use fort_state::StateProvider;

    assert!(
        GRANTS_DAO_V095_WASM.len() <= fort_vm::MAX_DEPLOY_CODE_BYTES_V18,
        "v0.9.5 Grants DAO exceeds 128 KiB V18 cap: {}B",
        GRANTS_DAO_V095_WASM.len()
    );

    // 1. Verify committed `deploy/genesis/maranaia-v0.9.5.json` (Protocol V18) exact allocations_root
    //    & Block-0 DaoUpgradeProxy + FortitudeGrantsDAO v0.9.5 + 3 Grexie pools + 5 vesting contracts!
    let genesis_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/genesis/maranaia-v0.9.5.json");
    let raw = std::fs::read_to_string(&genesis_path)
        .expect("deploy/genesis/maranaia-v0.9.5.json must exist");
    let doc: fort_node::types::GenesisDocument = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc.chain_id, MARANAIA_CHAIN_ID);
    assert_eq!(doc.initial_protocol_version, 18);
    assert_eq!(doc.vesting_genesis_ms, DEFAULT_MARANAIA_VESTING_GENESIS_MS);
    assert_eq!(doc.initial_validators.len(), 4);
    assert_ne!(doc.genesis_nonce, [0u8; 32]);

    let val_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::devnet_default().unwrap();
    cfg.chain_id = MARANAIA_CHAIN_ID;
    cfg.genesis_hash = doc.canonical_hash();
    cfg.validator_key = val_kp.clone();
    cfg.trusted_validators = vec![val_kp.address()];
    cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let provider = Arc::new(MemoryStateProvider::new());
    let vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(MARANAIA_CHAIN_ID, doc.canonical_hash());
    let node = FortNode::new(cfg, provider.clone(), vm);

    let authority_tag =
        fort_state::treasury::default_grants_dao_authority_tag_for_chain(MARANAIA_CHAIN_ID)
            .unwrap();
    let (dao_addr, _v_addrs, alloc_roots, final_roots) = node
        .install_monetary_policy_genesis_checked(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_V095_WASM,
            authority_tag,
            if doc.allocations_root == [0u8; 32] {
                None
            } else {
                Some(doc.allocations_root)
            },
        )
        .await
        .expect("Maranaia v0.9.5 V18 genesis installation must succeed");
    println!(
        "MARANAIA_V095_ALLOCATIONS_ROOT={}",
        hex::encode(alloc_roots.state_root)
    );
    println!(
        "MARANAIA_V095_GENESIS_HASH={}",
        hex::encode(doc.canonical_hash())
    );
    assert_eq!(
        alloc_roots.state_root, doc.allocations_root,
        "maranaia-v0.9.5.json allocations_root mismatch"
    );
    assert_ne!(final_roots.state_root, alloc_roots.state_root);

    // Verify delegated v0.9.5 views through DaoUpgradeProxy on Maranaia 4314
    let gh = node
        .call_contract_readonly(dao_addr, [0u8; 32], fip4_sel("genesisHash()").to_vec())
        .await
        .unwrap();
    assert_eq!(gh.as_slice(), &doc.canonical_hash());
    let boot_cnt = node
        .call_contract_readonly(
            dao_addr,
            [0u8; 32],
            fip4_sel("bootstrapActionCount()").to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(u64::from_le_bytes(boot_cnt.try_into().unwrap()), 0);
    let retired = node
        .call_contract_readonly(
            dao_addr,
            [0u8; 32],
            fip4_sel("bootstrapRetired()").to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(retired, vec![0u8]);
    let tot_pow = node
        .call_contract_readonly(
            dao_addr,
            [0u8; 32],
            fip4_sel("totalActiveVotingPower()").to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(u128::from_le_bytes(tot_pow.try_into().unwrap()), 10_000);
    let bond_esc = node
        .call_contract_readonly(dao_addr, [0u8; 32], fip4_sel("bondEscrow()").to_vec())
        .await
        .unwrap();
    assert_eq!(u128::from_le_bytes(bond_esc.try_into().unwrap()), 0);

    // 2. Verify Mainnet (4134) V18 genesis installation with v0.9.5 FortitudeGrantsDAO!
    let mut m_cfg = NodeConfig::devnet_default().unwrap();
    m_cfg.chain_id = MAINNET_CHAIN_ID;
    m_cfg.genesis_hash = sha3_256(b"fort:mainnet:4134:v0.9.5:test-genesis:");
    m_cfg.validator_key = val_kp.clone();
    m_cfg.trusted_validators = vec![val_kp.address()];
    m_cfg.protocol_schedule = ProtocolSchedule::v18_095_genesis();

    let m_provider = Arc::new(MemoryStateProvider::new());
    let m_vm = FortVm::with_v18_defaults()
        .unwrap()
        .with_chain_context(MAINNET_CHAIN_ID, m_cfg.genesis_hash);
    let m_node = FortNode::new(m_cfg, m_provider.clone(), m_vm);

    let m_auth_tag =
        fort_state::treasury::default_grants_dao_authority_tag_for_chain(MAINNET_CHAIN_ID)
            .unwrap();
    let (m_dao_addr, m_v_addrs, m_alloc, m_final) = m_node
        .install_monetary_policy_genesis_checked(
            DEFAULT_MARANAIA_VESTING_GENESIS_MS,
            VESTING_WASM,
            GRANTS_DAO_V095_WASM,
            m_auth_tag,
            None,
        )
        .await
        .expect("Mainnet 4134 V18 genesis installation with v0.9.5 DAO must succeed");
    assert_eq!(m_dao_addr, dao_treasury_address_for_chain(MAINNET_CHAIN_ID));
    assert_ne!(m_alloc.state_root, [0u8; 32]);
    assert_ne!(m_final.state_root, m_alloc.state_root);

    // Mainnet Role 0 auto-released 350K + 2.0M Grexie custody pools + exact FIP-104 supply conservation
    assert_eq!(
        m_provider.get_account(&m_v_addrs[0]).unwrap().unwrap().balance,
        7_650_000 * FORT
    );
    let m_snap = m_node.supply_snapshot();
    let m_ext = m_provider.get_supply_ext().unwrap();
    m_snap
        .verify_invariants_for_chain_with_ext(MAINNET_CHAIN_ID, &m_ext)
        .expect("Mainnet 4134 V18 FIP-104 conservation must hold");
    assert_eq!(
        m_node
            .call_contract_readonly(m_dao_addr, [0u8; 32], fip4_sel("timelockMs()").to_vec())
            .await
            .unwrap()
            .as_slice(),
        &(7 * 86_400_000u64).to_le_bytes()
    );
    assert_eq!(
        m_node
            .call_contract_readonly(
                m_dao_addr,
                [0u8; 32],
                fip4_sel("implementation()").to_vec(),
            )
            .await
            .unwrap()
            .as_slice(),
        fort_state::treasury::dao_implementation_address_for_chain(MAINNET_CHAIN_ID).as_bytes()
    );
}
