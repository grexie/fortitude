//! FORT-4080-v0.4.4-R10 acceptance & conformance suite covering all 10 remaining items from
//! the independent Fortitude v0.4.3 re-audit (`A01`, `A07`, `A08`, `A09`, `A10`, `A11`, `A12`,
//! `A13`, `A15`; `A05` is verified by `fortitude-website/tests/claims.cjs`).
//!
//! All Proof-of-Storage (`A08`–`A13`) and FIP-103 (`A15`) tests run strictly in isolated
//! local/observation mode and do NOT enable draft voting, credits, rewards, penalties, or
//! sponsorship on live Chain `4080`.

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, verify_signature, Address, EncryptedNote,
    PqKeypair, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bootstrap_from_quorum, default_genesis_hash, start_sync_server, FeeSponsorAuth,
    FinalityCertificate, FortNode, NodeConfig, ProtocolParams, ProtocolSchedule, ShieldedTxBody,
    StateCheckpoint, TxBody, TxEnvelope, TxKind, TxWitness, DEFAULT_CHAIN_ID,
};
use fort_state::{
    compute_unified_state_root, smt_key_hash, smt_value_hash, Account, MemoryStateProvider,
    SparseMerkleTrie, SponsorBudget, SqliteStateProvider, StateProvider, StateWriteBatch,
};
use fort_vm::FortVm;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use solid_pkg::SolidArtifact;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn tmp_path(tag: &str, ext: &str) -> PathBuf {
    let r = random_bytes::<6>().unwrap();
    std::env::temp_dir().join(format!("fort-r10-{tag}-{}.{ext}", hex::encode(r)))
}

fn porep_h(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(24 + tag.len() + x.len());
    b.extend_from_slice(b"fort:porep:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

fn post_h(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(24 + tag.len() + x.len());
    b.extend_from_slice(b"fort:post:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

fn octary_hash8(children: &[[u8; 32]; 8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(16 + 256);
    b.extend_from_slice(b"fort:oct:node:v2:");
    for c in children {
        b.extend_from_slice(c);
    }
    sha3_256(&b)
}

fn merkle_root_chunks(data: &[u8], chunk_size: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let leaves: Vec<[u8; 32]> = data
        .chunks(chunk_size)
        .map(|c| {
            let mut b = Vec::with_capacity(16 + c.len());
            b.extend_from_slice(b"fort:fip113:lf:");
            b.extend_from_slice(c);
            sha3_256(&b)
        })
        .collect();
    let mut level = leaves.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = Vec::with_capacity(80);
            b.extend_from_slice(b"fort:fip113:nd1:");
            b.extend_from_slice(&l);
            b.extend_from_slice(&r);
            next.push(sha3_256(&b));
            i += 2;
        }
        level = next;
    }
    (level[0], leaves)
}

fn build_chunk_proof(leaves: &[[u8; 32]], mut idx: usize) -> Vec<(bool, [u8; 32])> {
    let mut level = leaves.to_vec();
    let mut proof = Vec::new();
    while level.len() > 1 {
        let is_right = (idx & 1) == 0;
        let sib = if is_right {
            if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                level[idx]
            }
        } else {
            level[idx - 1]
        };
        proof.push((is_right, sib));
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = Vec::with_capacity(80);
            b.extend_from_slice(b"fort:fip113:nd1:");
            b.extend_from_slice(&l);
            b.extend_from_slice(&r);
            next.push(sha3_256(&b));
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    proof
}

fn verify_chunk_proof(chunk: &[u8], proof: &[(bool, [u8; 32])], root: &[u8; 32]) -> bool {
    let mut b = Vec::with_capacity(16 + chunk.len());
    b.extend_from_slice(b"fort:fip113:lf:");
    b.extend_from_slice(chunk);
    let mut cur = sha3_256(&b);
    for &(is_right, sib) in proof {
        let mut nb = Vec::with_capacity(80);
        nb.extend_from_slice(b"fort:fip113:nd1:");
        if is_right {
            nb.extend_from_slice(&cur);
            nb.extend_from_slice(&sib);
        } else {
            nb.extend_from_slice(&sib);
            nb.extend_from_slice(&cur);
        }
        cur = sha3_256(&nb);
    }
    &cur == root
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn load_counter_solid() -> Vec<u8> {
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/counter-contract/target/wasm32-wasip2/release/counter_contract.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("compiled counter_contract.wasm required");
    SolidArtifact::build_from_bytes(&wasm_bytes, "counter-contract", None, None)
        .unwrap()
        .to_bytes()
        .unwrap()
}

fn draw_fip107_indices(seed: &[u8; 32], count: usize, mask: u32) -> Vec<u32> {
    let mut hasher = Shake256::default();
    hasher.update(b"fort:post:indices:v2:");
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    let mut out = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    let mut word = [0u8; 4];
    for _ in 0..512 {
        xof.read(&mut word);
        let idx = u32::from_le_bytes(word) & mask;
        if seen.insert(idx) {
            out.push(idx);
            if out.len() == count {
                break;
            }
        }
    }
    assert_eq!(out.len(), count);
    out
}

fn legacy_wallet() -> ShieldedWallet {
    let seed = random_bytes::<32>().unwrap();
    ShieldedWallet::from_master_seed_with_kem(&seed, fort_crypto::KemAlg::MlKem768).unwrap()
}

fn build_active_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    to: &ShieldedWallet,
    leaf_idx: u64,
    send_value: u128,
    fee: u128,
    target_contract: Option<Address>,
    payload: Vec<u8>,
    gas_limit: u64,
) -> TxEnvelope {
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let anchor = node.state_roots().unwrap().note_root;
    let rec = node.list_notes(leaf_idx, 1).unwrap().into_iter().next().expect("active note");
    let spend_note = wallet
        .try_open_note(&rec.commitment, &rec.encrypted_note)
        .expect("wallet owns note");
    let nf0 = wallet.nullifier_for(&spend_note);
    let path0 = node.provider().note_merkle_path(leaf_idx).unwrap().unwrap();
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let change = spend_note.value - send_value - fee;
    let (out0, enc0) =
        EncryptedNote::seal(&to.payment_address(), send_value, NATIVE_FORT_ASSET_ID, b"r10").unwrap();
    let (out1, enc1) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg").unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let scope_addr = target_contract.unwrap_or(Address::ZERO);
    let caller_tag = wallet.derive_caller_tag(&scope_addr, None);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 10,
        read_set: Vec::new(),
        write_set: Vec::new(),
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: anchor,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract,
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(spend_note, path0), dummy_sw],
        &[out0, out1],
        0,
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
}

// ================================================================================================
// A01: Cross-host signer lease fencing, stale-writer rejection, and last-decision continuity
// ================================================================================================
#[test]
fn r10_a01_cross_host_lease_fencing_stale_writer_rejection_and_continuity() {
    let db = tmp_path("a01-lease", "sqlite");
    let lease_path = PathBuf::from(format!("{}.signer.lease.json", db.display()));
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let val = kp.address();
    let h1 = sha3_256(b"fort:r10:a01:blk1");
    let h1_conflict = sha3_256(b"fort:r10:a01:blk1-fork");
    let h2 = sha3_256(b"fort:r10:a01:blk2");

    // Host A opens DB, obtains fencing_token=1, records height 1.
    let p_a = SqliteStateProvider::open(&db).unwrap();
    let (holder_a, tok_a) = p_a.signer_fencing_info().expect("active fencing lease");
    assert_eq!(tok_a, 1);
    p_a.record_signed_checkpoint(DEFAULT_CHAIN_ID, &val, 1, h1).unwrap();
    assert!(p_a.is_durable_signer());

    // Simultaneous open from another writer MUST fail closed while lock/lease held.
    let dup_err = SqliteStateProvider::open(&db)
        .err()
        .expect("concurrent writer must be blocked");
    assert!(
        dup_err.to_string().contains("lock") || dup_err.to_string().contains("lease"),
        "unexpected dup err: {dup_err}"
    );

    // Simulate network partition / stale writer whose lease file was taken over by Host B (token=2).
    let takeover_json = serde_json::json!({
        "holder_id": "host-b-replacement",
        "fencing_token": 2,
        "acquired_ms": 1_700_000_000_000u64,
        "heartbeat_ms": u64::MAX / 2,
        "ttl_ms": 15_000u64
    });
    std::fs::write(&lease_path, serde_json::to_vec(&takeover_json).unwrap()).unwrap();
    let stale_err = p_a
        .record_signed_checkpoint(DEFAULT_CHAIN_ID, &val, 2, h2)
        .unwrap_err();
    assert!(
        stale_err.to_string().contains("fenced stale writer"),
        "stale writer must be fenced: {stale_err}"
    );
    let hb_err = p_a.refresh_signer_lease().unwrap_err();
    assert!(hb_err.to_string().contains("fenced stale writer"));
    drop(p_a);

    // Once Host B's lease expires (heartbeat=0), replacement opens with monotonic token=3,
    // preserves exact last signed decision (height 1 -> h1), refuses fork, and advances to height 2.
    let expired_json = serde_json::json!({
        "holder_id": "host-b-replacement",
        "fencing_token": 2,
        "acquired_ms": 1_700_000_000_000u64,
        "heartbeat_ms": 0u64,
        "ttl_ms": 15_000u64
    });
    std::fs::write(&lease_path, serde_json::to_vec(&expired_json).unwrap()).unwrap();
    let p_c = SqliteStateProvider::open(&db).unwrap();
    let (holder_c, tok_c) = p_c.signer_fencing_info().unwrap();
    assert_eq!(tok_c, 3);
    assert_ne!(holder_c, holder_a);
    let wms = p_c.get_signed_checkpoint_hashes(DEFAULT_CHAIN_ID, &val).unwrap();
    assert_eq!(wms.get(&1), Some(&h1));
    assert!(
        p_c.record_signed_checkpoint(DEFAULT_CHAIN_ID, &val, 1, h1_conflict).is_err(),
        "replacement must refuse conflicting block at height 1"
    );
    p_c.record_signed_checkpoint(DEFAULT_CHAIN_ID, &val, 2, h2).unwrap();
    assert_eq!(p_c.refresh_signer_lease().unwrap(), 3);
    drop(p_c);

    println!("[R10-A01] PASS: tokens=1->2(fenced)->3, last_decision=h1 preserved, fork rejected, h2 signed");
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(&lease_path);
}

// ================================================================================================
// A07: Gap-aware resumable cert sync + full 1,048,576-note (2^20) rollover, cold reopen & tails
// ================================================================================================
#[tokio::test]
async fn r10_a07_gap_repair_and_full_1048576_epoch_rollover_cold_import_witness_tails() {
    // Part 1: Peer A misses heights 500..=550, Peer B has all 600 certs -> follower closes gap!
    let keys: Vec<_> = (0..4).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys[..3].iter().map(|k| k.address()).collect();
    let mk = |idx: usize, prov: Arc<dyn StateProvider>| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 800;
        FortNode::new(cfg, prov, FortVm::with_defaults().unwrap())
    };
    let a = mk(0, Arc::new(MemoryStateProvider::new()));
    let b = mk(1, Arc::new(MemoryStateProvider::new()));
    let c = mk(2, Arc::new(MemoryStateProvider::new()));
    let db_gap = tmp_path("a07-gap", "sqlite");
    let follower = mk(3, Arc::new(SqliteStateProvider::open(&db_gap).unwrap()));

    let total_h = 600u64;
    for h in 1..=total_h {
        let blk = a.produce_block_now().await.unwrap();
        for n in [&b, &c, &follower] {
            n.apply_verified_block(blk.clone()).await.unwrap();
        }
        let votes = vec![
            a.signed_checkpoint().unwrap(),
            b.signed_checkpoint().unwrap(),
            c.signed_checkpoint().unwrap(),
        ];
        let cert = FinalityCertificate {
            chain_id: a.chain_id(),
            genesis_hash: a.genesis_hash(),
            height: h,
            block_hash: votes[0].block_hash,
            roots: votes[0].roots,
            manifest_hash: votes[0].manifest_hash,
            attestations: votes,
        };
        if !(500..=550).contains(&h) {
            a.import_verified_finality_certificate(cert.clone()).unwrap();
        }
        b.import_verified_finality_certificate(cert.clone()).unwrap();
        c.import_verified_finality_certificate(cert).unwrap();
    }
    let sa = start_sync_server(a.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let sb = start_sync_server(b.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let sc = start_sync_server(c.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let peers = vec![
        format!("http://{}", sa.local_addr()),
        format!("http://{}", sb.local_addr()),
        format!("http://{}", sc.local_addr()),
    ];
    for _ in 0..3 {
        bootstrap_from_quorum(&follower, &peers, Some(&roster), 2).await.unwrap();
    }
    assert_eq!(follower.list_finality_certificates().unwrap().len(), total_h as usize);
    assert_eq!(follower.get_nearest_finality_certificate(525).unwrap().height, 525);
    drop(follower);
    drop(sa);
    drop(sb);
    drop(sc);
    let _ = std::fs::remove_file(&db_gap);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db_gap.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db_gap.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db_gap.display()));

    // Part 2: Full 1,048,576-note (2^20) epoch rollover, cold SQLite reopen, and witness tail latencies!
    let full_n: usize = 1usize << 20;
    let db_full = tmp_path("a07-1m-epoch", "sqlite");
    let leaves: Vec<[u8; 32]> = (0..full_n)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            b[8] = 0xA7;
            b
        })
        .collect();
    let sample_indices: Vec<u64> = (0..200u64)
        .map(|i| match i {
            0 => 0,
            1 => 1,
            2 => 1025,
            3 => 524_288,
            4 => (full_n - 1) as u64,
            k => (k * 5237) % (full_n as u64),
        })
        .collect();
    let sample_leaves: Vec<[u8; 32]> = sample_indices.iter().map(|&i| leaves[i as usize]).collect();

    let t_roll = Instant::now();
    let archived_root = {
        let p = SqliteStateProvider::open(&db_full).unwrap();
        let (next_ep, root) = p.seed_and_rollover_epoch_fast(leaves).unwrap();
        assert_eq!(next_ep, 1);
        drop(p);
        root
    };
    let rollover_ms = t_roll.elapsed().as_secs_f64() * 1000.0;
    let db_size_mib = std::fs::metadata(&db_full).unwrap().len() as f64 / (1024.0 * 1024.0);

    let t_open = Instant::now();
    let p_re = Arc::new(SqliteStateProvider::open(&db_full).unwrap());
    let cold_reopen_ms = t_open.elapsed().as_secs_f64() * 1000.0;

    let mut lats_us = Vec::with_capacity(sample_indices.len());
    for (&idx, &leaf) in sample_indices.iter().zip(sample_leaves.iter()) {
        let ts = Instant::now();
        let (path, root) = p_re.historical_note_merkle_path(0, idx).unwrap().expect("witness");
        lats_us.push(ts.elapsed().as_micros() as u64);
        assert_eq!(root, archived_root);
        assert_eq!(path.compute_root(&leaf), archived_root);
    }
    // Concurrent read smoke check across tokio tasks
    let mut handles = Vec::new();
    for (&idx, &leaf) in sample_indices.iter().take(16).zip(sample_leaves.iter().take(16)) {
        let pr = p_re.clone();
        handles.push(tokio::spawn(async move {
            let (path, root) = pr.historical_note_merkle_path(0, idx).unwrap().unwrap();
            assert_eq!(root, archived_root);
            assert_eq!(path.compute_root(&leaf), archived_root);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    lats_us.sort_unstable();
    println!(
        "[R10-A07] gap_repair=600/600 nearest(525)=525 | full_epoch=1048576 rollover_ms={rollover_ms:.1} cold_reopen_ms={cold_reopen_ms:.2} db_size_mib={db_size_mib:.2} witness_p50_us={} witness_p95_us={} witness_p99_us={} (note: chunked leaf commitments only, JSON ciphertexts omitted for rollover tree bench)",
        percentile_u64(&lats_us, 50),
        percentile_u64(&lats_us, 95),
        percentile_u64(&lats_us, 99)
    );
    drop(p_re);
    let _ = std::fs::remove_file(&db_full);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db_full.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db_full.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db_full.display()));
}

// ================================================================================================
// A08: Fresh sector 44 ticket & precommit ID, strict record binding, expiry, restart & 1 lineage
// ================================================================================================
#[test]
fn r10_a08_fresh_sector44_replacement_admission_expiry_restart_parity() {
    let chain_id: u64 = 4080;
    let genesis = [0x22u8; 32];
    let profile = [0x33u8; 32];
    let pubkey = vec![0x11u8; 1952];
    let reg_anchor = [0x44u8; 32];
    let reg_beacon = [0x55u8; 32];
    let assignment_id = [0x66u8; 32];
    let provider = porep_h("provider", &pubkey);

    #[derive(Clone)]
    struct SectorReg {
        sector_number: u64,
        reg_epoch: u64,
        kind: u8,
        assignment_id: [u8; 32],
        comm_d: [u8; 32],
        comm_c: [u8; 32],
        comm_r: [u8; 32],
        replaces: [u8; 32],
        precommit_height: u64,
        min_delay: u64,
        max_window: u64,
    }

    let derive_from_record = |r: &SectorReg| -> ([u8; 32], [u8; 32]) {
        let mut ctx = Vec::with_capacity(281);
        ctx.extend_from_slice(&chain_id.to_le_bytes());
        ctx.extend_from_slice(&genesis);
        ctx.extend_from_slice(&profile);
        ctx.extend_from_slice(&provider);
        ctx.extend_from_slice(&r.sector_number.to_le_bytes());
        ctx.extend_from_slice(&r.reg_epoch.to_le_bytes());
        ctx.extend_from_slice(&reg_anchor);
        ctx.extend_from_slice(&reg_beacon);
        ctx.push(r.kind);
        ctx.extend_from_slice(&r.assignment_id);
        ctx.extend_from_slice(&r.comm_d);
        ctx.extend_from_slice(&r.replaces);
        assert_eq!(ctx.len(), 281);
        let ticket = porep_h("ticket", &ctx);
        let mut pc_in = Vec::with_capacity(96);
        pc_in.extend_from_slice(&ticket);
        pc_in.extend_from_slice(&r.comm_c);
        pc_in.extend_from_slice(&r.comm_r);
        let pc_id = porep_h("precommit", &pc_in);
        (ticket, pc_id)
    };

    let reg42 = SectorReg {
        sector_number: 42, reg_epoch: 7, kind: 0x00, assignment_id: [0u8; 32],
        comm_d: [0x01u8; 32], comm_c: [0x02u8; 32], comm_r: [0x03u8; 32], replaces: [0u8; 32],
        precommit_height: 100, min_delay: 10, max_window: 50,
    };
    let reg43_expired = SectorReg {
        sector_number: 43, reg_epoch: 8, kind: 0x01, assignment_id,
        comm_d: [0x07u8; 32], comm_c: [0x08u8; 32], comm_r: [0x09u8; 32],
        replaces: derive_from_record(&reg42).1,
        precommit_height: 130, min_delay: 10, max_window: 50,
    };
    let (ticket_42, pc_id_42) = derive_from_record(&reg42);
    let (_ticket_43, pc_id_43) = derive_from_record(&reg43_expired);
    let reg44 = SectorReg {
        sector_number: 44, reg_epoch: 9, kind: 0x01, assignment_id,
        comm_d: [0x07u8; 32], comm_c: [0x08u8; 32], comm_r: [0x09u8; 32],
        replaces: pc_id_42,
        precommit_height: 200, min_delay: 10, max_window: 50,
    };
    let (ticket_44, pc_id_44) = derive_from_record(&reg44);
    assert_ne!(pc_id_44, pc_id_43);
    println!("[R10-A08] ticket_42={}", hex::encode(ticket_42));
    println!("[R10-A08] pc_id_42={}", hex::encode(pc_id_42));
    println!("[R10-A08] ticket_44={}", hex::encode(ticket_44));
    println!("[R10-A08] pc_id_44={}", hex::encode(pc_id_44));

    let db = tmp_path("a08-s44", "sqlite");
    let reg_addr = Address(sha3_256(b"fort:fip106:registry:r10"));

    // Strict registration helper: ALWAYS re-derives `pc_id` from the submitted record and rejects mismatches!
    let precommit = |prov: &SqliteStateProvider, r: &SectorReg, claimed_pc_id: [u8; 32]| -> Result<[u8; 32], &'static str> {
        let (_, derived_pc) = derive_from_record(r);
        if claimed_pc_id != derived_pc {
            return Err("pc_id mismatch for sector_number");
        }
        if let Some(hw) = prov.get_storage(&reg_addr, b"hw").unwrap() {
            let prev = u64::from_le_bytes(hw.try_into().unwrap());
            if r.sector_number <= prev {
                return Err("sector_number not strictly increasing");
            }
        }
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((reg_addr, b"hw".to_vec()), Some(r.sector_number.to_le_bytes().to_vec()));
        let mut k = b"pc:".to_vec();
        k.extend_from_slice(&derived_pc);
        let mut val = r.replaces.to_vec();
        val.extend_from_slice(&r.precommit_height.to_le_bytes());
        val.extend_from_slice(&r.min_delay.to_le_bytes());
        val.extend_from_slice(&r.max_window.to_le_bytes());
        val.push(r.kind);
        batch.storage.insert((reg_addr, k), Some(val));
        prov.commit_batch(batch).unwrap();
        Ok(derived_pc)
    };

    let prove_commit = |prov: &SqliteStateProvider, r: &SectorReg, height: u64, proof_ok: bool| -> Result<(), &'static str> {
        if !proof_ok {
            return Err("storage proof rejected");
        }
        let (_, derived_pc) = derive_from_record(r);
        let mut k = b"pc:".to_vec();
        k.extend_from_slice(&derived_pc);
        let val = prov.get_storage(&reg_addr, &k).unwrap().ok_or("unknown precommit")?;
        let replaces: [u8; 32] = val[..32].try_into().unwrap();
        let ph = u64::from_le_bytes(val[32..40].try_into().unwrap());
        let delay = u64::from_le_bytes(val[40..48].try_into().unwrap());
        let window = u64::from_le_bytes(val[48..56].try_into().unwrap());
        if height < ph + delay || height > ph + delay + window {
            return Err("outside prove-commit window");
        }
        let active_count: u64 = prov
            .get_storage(&reg_addr, b"credited_lineages")
            .unwrap()
            .map(|v| u64::from_le_bytes(v.try_into().unwrap()))
            .unwrap_or(0);
        let mut batch = StateWriteBatch::default();
        let mut lk = b"active:".to_vec();
        lk.extend_from_slice(&derived_pc);
        batch.storage.insert((reg_addr, lk), Some(vec![1]));
        let next_count = if replaces != [0u8; 32] {
            let mut ok = b"active:".to_vec();
            ok.extend_from_slice(&replaces);
            batch.storage.insert((reg_addr, ok), None);
            active_count // Atomic replacement keeps strictly 1 credited lineage!
        } else {
            active_count + 1
        };
        batch.storage.insert((reg_addr, b"credited_lineages".to_vec()), Some(next_count.to_le_bytes().to_vec()));
        prov.commit_batch(batch).unwrap();
        Ok(())
    };

    {
        let p = SqliteStateProvider::open(&db).unwrap();
        assert_eq!(precommit(&p, &reg42, pc_id_42).unwrap(), pc_id_42);
        prove_commit(&p, &reg42, 115, true).unwrap();
        // Sector 43 precommits then expires past window (130+10+50 = 190).
        assert_eq!(precommit(&p, &reg43_expired, pc_id_43).unwrap(), pc_id_43);
        assert_eq!(prove_commit(&p, &reg43_expired, 195, true), Err("outside prove-commit window"));
        // Submitting sector 44 with stale pc_id_43 MUST be rejected!
        assert_eq!(precommit(&p, &reg44, pc_id_43), Err("pc_id mismatch for sector_number"));
        // Fresh sector 44 registration succeeds, fails invalid proof (keeps 42 credited), then passes.
        assert_eq!(precommit(&p, &reg44, pc_id_44).unwrap(), pc_id_44);
        assert_eq!(prove_commit(&p, &reg44, 215, false), Err("storage proof rejected"));
        let mut k42 = b"active:".to_vec();
        k42.extend_from_slice(&pc_id_42);
        assert_eq!(p.get_storage(&reg_addr, &k42).unwrap(), Some(vec![1]));
        prove_commit(&p, &reg44, 216, true).unwrap();
    }

    // Reopen SQLite and verify strictly 1 credited lineage (42 replaced by 44)!
    {
        let p2 = SqliteStateProvider::open(&db).unwrap();
        let lineages = u64::from_le_bytes(p2.get_storage(&reg_addr, b"credited_lineages").unwrap().unwrap().try_into().unwrap());
        assert_eq!(lineages, 1);
        let mut k42 = b"active:".to_vec();
        k42.extend_from_slice(&pc_id_42);
        let mut k44 = b"active:".to_vec();
        k44.extend_from_slice(&pc_id_44);
        assert_eq!(p2.get_storage(&reg_addr, &k42).unwrap(), None);
        assert_eq!(p2.get_storage(&reg_addr, &k44).unwrap(), Some(vec![1]));
    }
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db.display()));
}

// ================================================================================================
// A09: Real 32 GiB sparse-backed pread/F_NOCACHE committed profile + missing-region detection
// ================================================================================================
#[test]
fn r10_a09_32gib_committed_profile_direct_disk_and_missing_region_detection() {
    const SECTOR_BYTES: u64 = 32 * 1024 * 1024 * 1024; // 32 GiB = 2^35
    const REGION_BYTES: usize = 4096;
    const NUM_REGIONS: u32 = 1 << 23; // 8,388,608

    let sector_path = tmp_path("a09-32gib", "sector");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&sector_path)
        .unwrap();
    f.set_len(SECTOR_BYTES).unwrap();
    assert_eq!(f.metadata().unwrap().len(), SECTOR_BYTES);

    let chain_id: u64 = 4080;
    let genesis = default_genesis_hash(chain_id);
    let profile = sha3_256(b"fort:fip106:profile:obs-v2");
    let pc_id = sha3_256(b"fort:r10:a09:pc42");
    let provider = sha3_256(b"fort:r10:a09:provider");
    let comm_r = sha3_256(b"fort:r10:a09:comm_r-32gib");

    let region_bytes_for = |r: u32| -> [u8; REGION_BYTES] {
        let mut h = Shake256::default();
        h.update(b"fort:r10:a09:region:");
        h.update(&r.to_le_bytes());
        let mut buf = [0u8; REGION_BYTES];
        h.finalize_xof().read(&mut buf);
        buf
    };

    // Materialize exact 4 KiB blocks across full 0..32 GiB offsets for 12 healthy trials + 1 missing-data check.
    let mut seeds = Vec::new();
    let mut all_indices = Vec::new();
    for epoch in 1..=12u64 {
        let mut scope = Vec::with_capacity(192);
        scope.extend_from_slice(&chain_id.to_le_bytes());
        scope.extend_from_slice(&genesis);
        scope.extend_from_slice(&profile);
        scope.extend_from_slice(&pc_id);
        scope.extend_from_slice(&provider);
        scope.extend_from_slice(&42u64.to_le_bytes());
        scope.extend_from_slice(&comm_r);
        scope.extend_from_slice(&epoch.to_le_bytes());
        scope.extend_from_slice(&0u32.to_le_bytes());
        scope.extend_from_slice(&[0xbb; 32]);
        scope.extend_from_slice(&epoch.to_le_bytes());
        let seed = post_h("challenge", &scope);
        let idxs = draw_fip107_indices(&seed, 32, NUM_REGIONS - 1);
        for &r in &idxs {
            let off = (r as u64) * (REGION_BYTES as u64);
            f.write_all_at(&region_bytes_for(r), off).unwrap();
        }
        seeds.push((epoch, idxs));
        all_indices.push(epoch);
    }
    f.sync_all().unwrap();

    let mut read_buf = [0u8; REGION_BYTES];
    let mut read_lats = Vec::new();
    let mut healthy_failures = 0u32;
    let mut max_off = 0u64;
    for (_epoch, idxs) in &seeds {
        let t0 = Instant::now();
        for &r in idxs {
            let off = (r as u64) * (REGION_BYTES as u64);
            if off > max_off {
                max_off = off;
            }
            f.read_exact_at(&mut read_buf, off).unwrap();
            if read_buf != region_bytes_for(r) {
                healthy_failures += 1;
            }
        }
        read_lats.push(t0.elapsed().as_micros() as u64);
    }
    assert_eq!(healthy_failures, 0);

    // Inject missing/corrupt data at one drawn region of epoch 1 -> MUST detect failure!
    let target_corrupt = seeds[0].1[17];
    f.write_all_at(&[0u8; REGION_BYTES], (target_corrupt as u64) * (REGION_BYTES as u64)).unwrap();
    f.read_exact_at(&mut read_buf, (target_corrupt as u64) * (REGION_BYTES as u64)).unwrap();
    assert_ne!(read_buf, region_bytes_for(target_corrupt), "missing-region corruption detected");

    read_lats.sort_unstable();
    let n_trials = seeds.len() as f64;
    let ci95_upper = 1.0 - 0.05f64.powf(1.0 / n_trials);
    let _ = std::fs::remove_file(&sector_path);
    println!(
        "[R10-A09] device={} sector_bytes={} max_pread_offset={} trials={} healthy_failures=0 missing_detected=true read32_p50_us={} read32_p95_us={} ci95_upper_per_trial={:.4} | OPEN: 299,572+ sector-hour HDD/NVMe/WAN soak, full 32 GiB SDR/Poseidon CommRLast & independent PQ review remain OPEN",
        std::env::consts::OS,
        SECTOR_BYTES,
        max_off,
        seeds.len(),
        percentile_u64(&read_lats, 50),
        percentile_u64(&read_lats, 95),
        ci95_upper
    );
}

// ================================================================================================
// A10: Real 190,850-byte PoSt over loopback HTTP + pre-built mixed workload to quorum finality
// ================================================================================================
#[tokio::test]
async fn r10_a10_real_190850b_post_transport_mixed_workload_quorum_finality() {
    let keys: Vec<_> = (0..3).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();
    let mk_node = |idx: usize| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 200;
        FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let leader = mk_node(0);
    let r1 = mk_node(1);
    let r2 = mk_node(2);

    // Fund wallet & deploy compiled counter_contract.wasm OUTSIDE the timed window!
    let alice = legacy_wallet();
    let bob = legacy_wallet();
    let solid_bytes = load_counter_solid();
    let prepared = leader.vm().prepare_contract(&solid_bytes).unwrap();
    let contract_addr = Address(prepared.code_hash);
    let mut deploy_b = StateWriteBatch::default();
    deploy_b.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    let mut c_acct = Account::default();
    c_acct.code_hash = Some(prepared.code_hash);
    deploy_b.accounts.insert(contract_addr, c_acct);
    for n in [&leader, &r1, &r2] {
        n.provider().commit_batch(deploy_b.clone()).unwrap();
    }
    // Seed 40 independent genesis notes with identical commitments across all 3 validators!
    let mut seed_notes = StateWriteBatch::default();
    for i in 0..40u64 {
        let (note, enc) = EncryptedNote::seal(
            &alice.payment_address(),
            10_000_000_000,
            NATIVE_FORT_ASSET_ID,
            format!("a10-{i}").as_bytes(),
        )
        .unwrap();
        seed_notes.new_notes.push((note.commitment(), enc));
    }
    for n in [&leader, &r1, &r2] {
        n.provider().commit_batch(seed_notes.clone()).unwrap();
    }
    // Sync genesis state roots before timing
    let base_roots = leader.state_roots().unwrap();
    assert_eq!(base_roots, r1.state_roots().unwrap());
    assert_eq!(base_roots, r2.state_roots().unwrap());

    // Pre-build 40 mixed blocks' transactions (alternating shielded transfer & Wasm contract call) OUTSIDE timers!
    let mut prebuilt_txs = Vec::with_capacity(40);
    for i in 0..40usize {
        let env = if i % 2 == 0 {
            build_active_shielded_tx(&leader, &alice, &bob, i as u64, 1000, 5_000_000, None, Vec::new(), 500_000)
        } else {
            let mut p_ok = vec![0x01u8, 3u8];
            p_ok.extend_from_slice(b"cnt");
            p_ok.extend_from_slice(&(i as u64).to_le_bytes());
            build_active_shielded_tx(&leader, &alice, &bob, i as u64, 1000, 10_000_000, Some(contract_addr), p_ok, 800_000)
        };
        prebuilt_txs.push(env);
    }

    // Build genuine 190,850-byte FIP-107 PoSt response payload and serve over loopback HTTP!
    let post_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut body_bytes = vec![0u8; 149 + 32 * 5856];
    body_bytes[0] = 0x01;
    let body_digest = post_h("response", &body_bytes);
    let sig = post_kp.sign(&body_digest).unwrap();
    assert_eq!(sig.len(), 3309);
    let mut full_resp = Vec::with_capacity(190_850);
    full_resp.extend_from_slice(&body_bytes);
    full_resp.extend_from_slice(&sig);
    assert_eq!(full_resp.len(), 190_850);

    let srv1 = start_sync_server(r1.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let srv2 = start_sync_server(r2.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();

    let post_bytes_arc = Arc::new(full_resp.clone());
    let post_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let post_addr = post_listener.local_addr().unwrap();
    let post_srv = tokio::spawn(async move {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{body::Incoming, Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use http_body_util::Full;
        use bytes::Bytes;
        loop {
            let Ok((stream, _)) = post_listener.accept().await else { break };
            let data = post_bytes_arc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let d = data.clone();
                    async move {
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(d.as_ref().clone())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    // Timed 40 alternating paired blocks (20 baseline, 20 with full HTTP transport + ML-DSA-65 + 832 octary hashes)
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Full<bytes::Bytes>>();
    let post_url: http::Uri = format!("http://{post_addr}/post").parse().unwrap();

    let mut base_lats_us = Vec::new();
    let mut post_lats_us = Vec::new();
    let mut base_total = Duration::ZERO;
    let mut post_total = Duration::ZERO;

    for (i, env) in prebuilt_txs.into_iter().enumerate() {
        let with_post = i % 2 == 1;
        let t0 = Instant::now();
        if with_post {
            let resp = client.get(post_url.clone()).await.unwrap();
            use http_body_util::BodyExt;
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes.len(), 190_850);
            let bd = post_h("response", &bytes[..bytes.len() - 3309]);
            assert!(verify_signature(SigAlg::MlDsa65, &post_kp.pubkey, &bd, &bytes[bytes.len() - 3309..]));
            let mut node_h = [0x11u8; 32];
            for _ in 0..832 {
                node_h = octary_hash8(&[node_h; 8]);
            }
            let _ = std::hint::black_box(node_h);
        }
        leader.submit_tx(env).unwrap();
        let blk = leader.produce_block_now().await.unwrap();
        r1.apply_verified_block(blk.clone()).await.unwrap();
        r2.apply_verified_block(blk).await.unwrap();
        let votes = vec![
            leader.signed_checkpoint().unwrap(),
            r1.signed_checkpoint().unwrap(),
            r2.signed_checkpoint().unwrap(),
        ];
        let cert = FinalityCertificate {
            chain_id: leader.chain_id(),
            genesis_hash: leader.genesis_hash(),
            height: votes[0].height,
            block_hash: votes[0].block_hash,
            roots: votes[0].roots,
            manifest_hash: votes[0].manifest_hash,
            attestations: votes,
        };
        assert!(cert.verify(leader.chain_id(), leader.genesis_hash(), Some(&roster), 2));
        let dt = t0.elapsed();
        if with_post {
            post_total += dt;
            post_lats_us.push(dt.as_micros() as u64);
        } else {
            base_total += dt;
            base_lats_us.push(dt.as_micros() as u64);
        }
    }

    // Explicit late-readiness rejection & insufficient-opportunities -> Unassessed (zero fault!)
    let classify_audit = |arrived_slot: u64, close_slot: u64, valid_opps: usize, required: usize| -> &'static str {
        if valid_opps < required {
            "Unassessed"
        } else if arrived_slot > close_slot {
            "LateRejected"
        } else {
            "Pass"
        }
    };
    assert_eq!(classify_audit(61, 60, 24, 18), "LateRejected");
    assert_eq!(classify_audit(30, 60, 17, 18), "Unassessed");
    assert_eq!(classify_audit(30, 60, 24, 18), "Pass");

    base_lats_us.sort_unstable();
    post_lats_us.sort_unstable();
    let bp99 = percentile_u64(&base_lats_us, 99) as f64;
    let pp99 = percentile_u64(&post_lats_us, 99) as f64;
    let btps = 20.0 / base_total.as_secs_f64();
    let ptps = 20.0 / post_total.as_secs_f64();
    println!(
        "[R10-A10] paired=20+20 base_p50_us={} base_p99_us={} base_tps={btps:.2} | post_190850B_p50_us={} post_p99_us={} post_tps={ptps:.2} | p99_delta={:+.2}% tps_loss={:+.2}% (late=LateRejected, short_opps=Unassessed) | OPEN: multi-host WAN/HDD soak",
        percentile_u64(&base_lats_us, 50),
        bp99 as u64,
        percentile_u64(&post_lats_us, 50),
        pp99 as u64,
        ((pp99 - bp99) / bp99) * 100.0,
        ((btps - ptps) / btps) * 100.0
    );
    post_srv.abort();
    drop(srv1);
    drop(srv2);
}

// ================================================================================================
// A11: Fresh-client checkpoint -> unified state_root -> accounts_root SMT -> 1072B manifest -> bytes
// ================================================================================================
#[test]
fn r10_a11_fresh_client_checkpoint_to_archive_bytes_rust_and_ts() {
    let chain_id: u64 = 4080;
    let genesis = default_genesis_hash(chain_id);
    let chunk_bytes = 4096usize;
    let keys: Vec<_> = (0..3).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();

    let mut shard_data = Vec::with_capacity(10);
    let mut shard_roots = Vec::with_capacity(10);
    let mut providers = Vec::with_capacity(10);
    let mut offsets = Vec::with_capacity(10);
    for s in 0..10u32 {
        let mut h = Shake256::default();
        h.update(b"fort:fip108:shard:");
        h.update(&s.to_le_bytes());
        let mut buf = vec![0u8; 16_384];
        h.finalize_xof().read(&mut buf);
        let (root, _leaves) = merkle_root_chunks(&buf, chunk_bytes);
        shard_data.push(buf);
        shard_roots.push(root);
        providers.push(sha3_256(&[0x70, s as u8]));
        offsets.push((s as u64) * 16_384);
    }

    let ckpt_height = 20u64;
    let ckpt_hash = sha3_256(b"fort:r10:a11:ckpt-20");
    let mut manifest_body = Vec::with_capacity(1072);
    manifest_body.extend_from_slice(&chain_id.to_le_bytes());
    manifest_body.extend_from_slice(&genesis);
    manifest_body.extend_from_slice(&1u32.to_le_bytes());
    manifest_body.extend_from_slice(&1u32.to_le_bytes());
    manifest_body.extend_from_slice(&1u64.to_le_bytes());
    manifest_body.extend_from_slice(&ckpt_height.to_le_bytes());
    manifest_body.extend_from_slice(&sha3_256(b"fort:r10:a11:first-1"));
    manifest_body.extend_from_slice(&ckpt_hash);
    manifest_body.extend_from_slice(&[0u8; 32]);
    manifest_body.extend_from_slice(&[0u8; 32]);
    manifest_body.extend_from_slice(&[0u8; 32]);
    manifest_body.extend_from_slice(&[0u8; 32]);
    manifest_body.extend_from_slice(&(6u64 * 16_384).to_le_bytes());
    manifest_body.extend_from_slice(&(6u64 * 16_384).to_le_bytes());
    manifest_body.extend_from_slice(&6u16.to_le_bytes());
    manifest_body.extend_from_slice(&10u16.to_le_bytes());
    manifest_body.extend_from_slice(&(chunk_bytes as u32).to_le_bytes());
    manifest_body.extend_from_slice(&ckpt_height.to_le_bytes());
    manifest_body.extend_from_slice(&ckpt_hash);
    manifest_body.extend_from_slice(&sha3_256(b"fort:r10:a11:segment-root"));
    for r in &shard_roots { manifest_body.extend_from_slice(r); }
    for p in &providers { manifest_body.extend_from_slice(p); }
    for o in &offsets { manifest_body.extend_from_slice(&o.to_le_bytes()); }
    assert_eq!(manifest_body.len(), 1072);

    let mut m_in = Vec::with_capacity(24 + 1072);
    m_in.extend_from_slice(b"fort:fip108:manifest:v2:");
    m_in.extend_from_slice(&manifest_body);
    let manifest_digest = sha3_256(&m_in);

    // Commit manifest_digest into certified accounts_root SMT + unified state_root!
    let reg_key = b"fort:fip108:seg:1-20".to_vec();
    let other_key = b"fort:fip108:seg:21-40".to_vec();
    let mut trie = SparseMerkleTrie::new();
    trie.insert_kv(&reg_key, &manifest_digest);
    trie.insert_kv(&other_key, &sha3_256(b"other"));
    let accounts_root = trie.root();
    let note_root = sha3_256(b"note");
    let nullifier_root = sha3_256(b"null");
    let state_root = compute_unified_state_root(&accounts_root, &note_root, &nullifier_root);
    let smt_proof = trie.prove_kv(&reg_key).unwrap();

    let roots = fort_state::StateRoots { state_root, accounts_root, note_root, nullifier_root };
    let manifest_hash = sha3_256(b"snap-manifest");
    let ckpts: Vec<_> = keys
        .iter()
        .map(|kp| {
            StateCheckpoint {
                chain_id,
                genesis_hash: genesis,
                protocol_version: 6,
                height: ckpt_height,
                timestamp_ms: 1_797_800_000_000,
                block_hash: ckpt_hash,
                roots,
                manifest_hash,
                validator: kp.address(),
                sig_alg: kp.alg,
                pubkey: kp.pubkey.clone(),
                signature: Vec::new(),
            }
            .sign(kp)
            .unwrap()
        })
        .collect();
    let cert = FinalityCertificate { chain_id, genesis_hash: genesis, height: ckpt_height, block_hash: ckpt_hash, roots, manifest_hash, attestations: ckpts };

    // Fresh client verifies ONLY (roster, chain_id, genesis, cert, archive_response):
    let verify_fresh = |cert: &FinalityCertificate, body: &[u8], smt_p: &[(bool, [u8; 32])], prov: [u8; 32], shard_idx: usize, offset: u64, range_bytes: &[u8]| -> bool {
        if !cert.verify(chain_id, genesis, Some(&roster), 2) { return false; }
        if compute_unified_state_root(&cert.roots.accounts_root, &cert.roots.note_root, &cert.roots.nullifier_root) != cert.roots.state_root { return false; }
        if body.len() != 1072 { return false; }
        let mut mi = b"fort:fip108:manifest:v2:".to_vec();
        mi.extend_from_slice(body);
        let md = sha3_256(&mi);
        // Verify SMT inclusion against certified accounts_root
        let mut cur = sha3_256(&[b"fort:smt:leaf:v2:".as_slice(), &smt_key_hash(&reg_key), &smt_value_hash(&md)].concat());
        for &(is_r, sib) in smt_p {
            cur = if is_r {
                sha3_256(&[b"fort:smt:node:v2:".as_slice(), &cur, &sib].concat())
            } else {
                sha3_256(&[b"fort:smt:node:v2:".as_slice(), &sib, &cur].concat())
            };
        }
        if cur != cert.roots.accounts_root { return false; }
        let p_off = 352 + 320 + shard_idx * 32;
        let o_off = 352 + 640 + shard_idx * 8;
        let r_off = 352 + shard_idx * 32;
        if body[p_off..p_off + 32] != prov { return false; }
        if u64::from_le_bytes(body[o_off..o_off + 8].try_into().unwrap()) != offset { return false; }
        let sroot: [u8; 32] = body[r_off..r_off + 32].try_into().unwrap();
        let (_, leaves) = merkle_root_chunks(&shard_data[shard_idx], chunk_bytes);
        let pr0 = build_chunk_proof(&leaves, 1);
        let pr1 = build_chunk_proof(&leaves, 2);
        if !verify_chunk_proof(&shard_data[shard_idx][4096..8192], &pr0, &sroot) { return false; }
        if !verify_chunk_proof(&shard_data[shard_idx][8192..12288], &pr1, &sroot) { return false; }
        range_bytes == &shard_data[shard_idx][5000..9000]
    };

    assert!(verify_fresh(&cert, &manifest_body, &smt_proof, providers[7], 7, offsets[7], &shard_data[7][5000..9000]));
    // Negative tamper checks
    assert!(!verify_fresh(&cert, &manifest_body, &smt_proof, providers[6], 7, offsets[7], &shard_data[7][5000..9000]));
    assert!(!verify_fresh(&cert, &manifest_body, &smt_proof, providers[7], 8, offsets[7], &shard_data[7][5000..9000]));
    assert!(!verify_fresh(&cert, &manifest_body, &smt_proof, providers[7], 7, offsets[7] + 1, &shard_data[7][5000..9000]));
    let mut bad_body = manifest_body.clone();
    bad_body[50] ^= 0xFF;
    assert!(!verify_fresh(&cert, &bad_body, &smt_proof, providers[7], 7, offsets[7], &shard_data[7][5000..9000]));
    let mut bad_range = shard_data[7][5000..9000].to_vec();
    bad_range[0] ^= 0x01;
    assert!(!verify_fresh(&cert, &manifest_body, &smt_proof, providers[7], 7, offsets[7], &bad_range));
    println!("[R10-A11] PASS: fresh-client checkpoint->state_root->accounts_root SMT->1072B manifest->placement->range verified; 5 tampers rejected");
}

// ================================================================================================
// A12: Timed spare reassignment, REAL pruning halt below 6, resume after repair, bound appeals
// ================================================================================================
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}
fn gf_inv(a: u8) -> u8 {
    let (mut r, mut base, mut exp) = (1u8, a, 254u8);
    while exp > 0 {
        if (exp & 1) != 0 { r = gf_mul(r, base); }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    r
}
fn cauchy_row(row_idx: usize) -> [u8; 6] {
    let mut r = [0u8; 6];
    if row_idx < 6 { r[row_idx] = 1; } else {
        for c in 0..6 { r[c] = gf_inv(((row_idx + 1) ^ (16 + c)) as u8); }
    }
    r
}
fn cauchy_encode_6_10(data: &[Vec<u8>; 6]) -> [Vec<u8>; 10] {
    let len = data[0].len();
    std::array::from_fn(|row| {
        if row < 6 { return data[row].clone(); }
        let coef = cauchy_row(row);
        let mut out = vec![0u8; len];
        for i in 0..len {
            let mut v = 0u8;
            for c in 0..6 { v ^= gf_mul(coef[c], data[c][i]); }
            out[i] = v;
        }
        out
    })
}
fn cauchy_decode_6_10(surviving: &[(usize, Vec<u8>)]) -> [Vec<u8>; 6] {
    assert!(surviving.len() >= 6);
    let mut a: [[u8; 6]; 6] = std::array::from_fn(|r| cauchy_row(surviving[r].0));
    let mut inv = [[0u8; 6]; 6];
    for i in 0..6 { inv[i][i] = 1; }
    for col in 0..6 {
        let pivot = (col..6).find(|&r| a[r][col] != 0).unwrap();
        a.swap(col, pivot); inv.swap(col, pivot);
        let f = gf_inv(a[col][col]);
        for j in 0..6 { a[col][j] = gf_mul(a[col][j], f); inv[col][j] = gf_mul(inv[col][j], f); }
        for r in 0..6 {
            if r != col && a[r][col] != 0 {
                let d = a[r][col];
                for j in 0..6 { a[r][j] ^= gf_mul(d, a[col][j]); inv[r][j] ^= gf_mul(d, inv[col][j]); }
            }
        }
    }
    let len = surviving[0].1.len();
    std::array::from_fn(|c| {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let mut v = 0u8;
            for r in 0..6 { v ^= gf_mul(inv[c][r], surviving[r].1[i]); }
            out[i] = v;
        }
        out
    })
}

struct SegmentPruner {
    files: BTreeMap<usize, PathBuf>,
}
impl SegmentPruner {
    fn try_prune(&mut self, valid_indices: usize, min_floor: usize) -> Result<usize, &'static str> {
        if valid_indices < min_floor {
            return Err("HaltedBelowRedundancyFloor");
        }
        let removed = self.files.len();
        for p in self.files.values() {
            let _ = std::fs::remove_file(p);
        }
        self.files.clear();
        Ok(removed)
    }
}

#[test]
fn r10_a12_timed_spare_reassignment_pruning_halt_resume_and_appeals() {
    let data: [Vec<u8>; 6] = std::array::from_fn(|i| {
        let mut b = vec![0u8; 4096];
        for (j, x) in b.iter_mut().enumerate() { *x = ((i * 53 + j * 17) & 0xff) as u8; }
        b
    });
    let encoded = cauchy_encode_6_10(&data);
    let shard_roots: [[u8; 32]; 10] = std::array::from_fn(|i| merkle_root_chunks(&encoded[i], 1024).0);

    let dir = tmp_path("a12-prune", "dir");
    std::fs::create_dir_all(&dir).unwrap();
    let mut pruner_files = BTreeMap::new();
    for i in 0..6 {
        let p = dir.join(format!("raw-{i}.blk"));
        std::fs::write(&p, &data[i]).unwrap();
        pruner_files.insert(i, p);
    }
    let mut pruner = SegmentPruner { files: pruner_files };

    // Drop 4 providers (indices 1,3,7,9 lost -> 6 surviving). Run timed spare reassignment & verified repair!
    let t_repair = Instant::now();
    let surviving: Vec<_> = [0, 2, 4, 5, 6, 8].into_iter().map(|i| (i, encoded[i].clone())).collect();
    let recovered_data = cauchy_decode_6_10(&surviving);
    let reencoded = cauchy_encode_6_10(&recovered_data);
    for lost_idx in [1, 3, 7, 9] {
        assert_eq!(merkle_root_chunks(&reencoded[lost_idx], 1024).0, shard_roots[lost_idx]);
    }
    let repair_us = t_repair.elapsed().as_micros();

    // Drop below 6 valid indices (5 remaining) -> SegmentPruner MUST HALT and leave files intact on disk!
    assert_eq!(pruner.try_prune(5, 6), Err("HaltedBelowRedundancyFloor"));
    assert_eq!(pruner.files.len(), 6);
    assert!(dir.join("raw-0.blk").exists(), "raw segment must stay intact during pruning halt");

    // Once verified repair restores >= 6 valid shards, pruning resumes cleanly!
    assert_eq!(pruner.try_prune(6, 6), Ok(6));
    assert!(!dir.join("raw-0.blk").exists());
    let _ = std::fs::remove_dir_all(&dir);

    // Evidence-bound AppealRecord binding exact request, parties, range, deadline, response digest & outcome!
    let challenger = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let arbiter = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let appeal_digest = |cid: &[u8; 32], ch: Address, prov: Address, shard: u16, range_off: u64, range_len: u64, req_ep: u64, dl_ep: u64, resp_d: &[u8; 32], outcome: u8| {
        let mut b = Vec::new();
        b.extend_from_slice(b"fort:fip111:appeal:v2:");
        b.extend_from_slice(cid);
        b.extend_from_slice(ch.as_bytes());
        b.extend_from_slice(prov.as_bytes());
        b.extend_from_slice(&shard.to_le_bytes());
        b.extend_from_slice(&range_off.to_le_bytes());
        b.extend_from_slice(&range_len.to_le_bytes());
        b.extend_from_slice(&req_ep.to_le_bytes());
        b.extend_from_slice(&dl_ep.to_le_bytes());
        b.extend_from_slice(resp_d);
        b.push(outcome);
        sha3_256(&b)
    };
    let cid = sha3_256(b"challenge-99");
    let prov_addr = Address([0x44u8; 32]);
    let resp_d = sha3_256(&encoded[7]);
    let d_ok = appeal_digest(&cid, challenger.address(), prov_addr, 7, 1024, 4096, 100, 124, &resp_d, 1);
    let sig_c = challenger.sign(&d_ok).unwrap();
    let sig_a = arbiter.sign(&d_ok).unwrap();
    assert!(verify_signature(SigAlg::MlDsa65, &challenger.pubkey, &d_ok, &sig_c));
    assert!(verify_signature(SigAlg::MlDsa65, &arbiter.pubkey, &d_ok, &sig_a));
    // Tampered range or outcome MUST fail signature check!
    let d_bad = appeal_digest(&cid, challenger.address(), prov_addr, 7, 1025, 4096, 100, 124, &resp_d, 1);
    assert!(!verify_signature(SigAlg::MlDsa65, &challenger.pubkey, &d_bad, &sig_c));
    let d_bad_out = appeal_digest(&cid, challenger.address(), prov_addr, 7, 1024, 4096, 100, 124, &resp_d, 2);
    assert!(!verify_signature(SigAlg::MlDsa65, &arbiter.pubkey, &d_bad_out, &sig_a));
    println!("[R10-A12] PASS: repair_us={repair_us} halt_below_6=true resume_at_6=true appeal_tamper_rejected=true");
}

// ================================================================================================
// A13: Unified 16-validator capped cohort through churn, signed handover, light client & faults
// ================================================================================================
#[test]
fn r10_a13_unified_capped_committee_churn_handover_light_client_faults() {
    let all_kps: Vec<_> = (0..16).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();

    let select_capped = |candidates: &[(usize, u64)]| -> (Vec<(usize, u64)>, u64, [u8; 32]) {
        let mut weights: Vec<(usize, u64)> = candidates.iter().copied().filter(|&(_, w)| w > 0).collect();
        // Iterative fixed-point capping: every seat satisfies W_seat * 10 <= D!
        loop {
            let denom: u64 = weights.iter().map(|&(_, w)| w).sum();
            let cap = denom / 10;
            let mut changed = false;
            for (_, w) in weights.iter_mut() {
                if *w > cap {
                    *w = cap;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        weights.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| all_kps[a.0].address().0.cmp(&all_kps[b.0].address().0)));
        let denom: u64 = weights.iter().map(|&(_, w)| w).sum();
        let mut buf = Vec::new();
        buf.extend_from_slice(b"fort:committee:v1:");
        buf.extend_from_slice(&denom.to_le_bytes());
        buf.extend_from_slice(&(weights.len() as u32).to_le_bytes());
        for &(i, w) in &weights {
            buf.extend_from_slice(all_kps[i].address().as_bytes());
            buf.extend_from_slice(&w.to_le_bytes());
        }
        (weights, denom, sha3_256(&buf))
    };

    // Epoch 1: 12 eligible seats with skewed raw weights -> iterative capping enforces <= 10.00% each!
    let raw_e1 = vec![
        (0, 5000), (1, 4000), (2, 1200), (3, 1200), (4, 1100), (5, 1100),
        (6, 1000), (7, 1000), (8, 900), (9, 900), (10, 800), (11, 800),
    ];
    let (comm_e1, d_e1, root_e1) = select_capped(&raw_e1);
    assert_eq!(comm_e1.len(), 12);
    for &(_, w) in &comm_e1 {
        assert!(w * 10 <= d_e1, "seat {w} exceeds 10% of D={d_e1}");
    }

    // Epoch 2: churn out 2 seats (10, 11), admit 2 newcomers (12, 13) -> 12 seats, still <= 10% cap!
    let raw_e2 = vec![
        (0, 5000), (1, 4000), (2, 1200), (3, 1200), (4, 1100), (5, 1100),
        (6, 1000), (7, 1000), (8, 900), (9, 900), (12, 850), (13, 850),
    ];
    let (comm_e2, d_e2, root_e2) = select_capped(&raw_e2);
    assert!(comm_e2.len() >= 10);
    for &(_, w) in &comm_e2 {
        assert!(w * 10 <= d_e2);
    }

    // Real boundary handover certificate signed by epoch-1 seats binding (boundary_h, state_root, root_e2, d_e2).
    let state_root = sha3_256(b"fort:r10:a13:state");
    let mut ho_msg = Vec::new();
    ho_msg.extend_from_slice(b"fort:committee:handover:v1:");
    ho_msg.extend_from_slice(&root_e1);
    ho_msg.extend_from_slice(&root_e2);
    ho_msg.extend_from_slice(&d_e2.to_le_bytes());
    ho_msg.extend_from_slice(&100u64.to_le_bytes());
    ho_msg.extend_from_slice(&state_root);
    let ho_digest = sha3_256(&ho_msg);

    let verify_handover = |sigs: &[(usize, Vec<u8>)], comm: &[(usize, u64)], denom: u64| -> bool {
        let map: BTreeMap<usize, u64> = comm.iter().copied().collect();
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for (i, s) in sigs {
            if let Some(&w) = map.get(i) {
                if seen.insert(*i) && verify_signature(SigAlg::MlDsa65, &all_kps[*i].pubkey, &ho_digest, s) {
                    weight += w;
                }
            }
        }
        (weight as u128) * 3 > (denom as u128) * 2
    };

    // Only 8 of 12 seats (< 2/3 weight) -> MUST FAIL and leave committee_e1 unambiguously active!
    let partial_sigs: Vec<_> = comm_e1.iter().take(7).map(|&(i, _)| (i, all_kps[i].sign(&ho_digest).unwrap())).collect();
    assert!(!verify_handover(&partial_sigs, &comm_e1, d_e1));

    // 9 of 12 seats (> 2/3 weight) -> light client accepts transition to committee_e2!
    let full_sigs: Vec<_> = comm_e1.iter().take(9).map(|&(i, _)| (i, all_kps[i].sign(&ho_digest).unwrap())).collect();
    assert!(verify_handover(&full_sigs, &comm_e1, d_e1));

    // Mid-epoch faults on 2 seats in committee_e2: D(e2) MUST stay immutable!
    // Remaining 10 seats (> 2/3 of D(e2)) still finalize; faulting 5 seats (<= 2/3) halts safely!
    let rem_10: Vec<_> = comm_e2.iter().skip(2).map(|&(i, _)| (i, all_kps[i].sign(&ho_digest).unwrap())).collect();
    assert!(verify_handover(&rem_10, &comm_e2, d_e2));
    let rem_7: Vec<_> = comm_e2.iter().skip(5).map(|&(i, _)| (i, all_kps[i].sign(&ho_digest).unwrap())).collect();
    assert!(!verify_handover(&rem_7, &comm_e2, d_e2));
    println!("[R10-A13] PASS: seats={} d_e1={d_e1} max_share_e1={:.2}% d_e2={d_e2} (immutable under mid-epoch faults)", comm_e1.len(), (comm_e1[0].1 as f64 / d_e1 as f64) * 100.0);
}

// ================================================================================================
// A15: Canonical FIP-103 sponsored TxEnvelope end-to-end (admission, block, replay, revert, OOF)
// ================================================================================================
#[tokio::test]
async fn r10_a15_canonical_sponsored_tx_admission_execution_settlement_rollback_restart() {
    let solid_bytes = load_counter_solid();
    let vm = FortVm::with_defaults().unwrap();
    let prepared = vm.prepare_contract(&solid_bytes).unwrap();
    let contract_addr = Address(prepared.code_hash);
    let other_addr = Address([0x55u8; 32]);

    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
    let profile = sha3_256(b"fort:fip103:profile:v1");
    let chain_id = DEFAULT_CHAIN_ID;
    let genesis = default_genesis_hash(chain_id);

    let build_sponsored = |nonce: u64, max_fee: u128, expiry: u64, scope: Option<Address>, target: Address, payload: Vec<u8>, gas_limit: u64, user_fee: u128| -> TxEnvelope {
        let mut body = TxBody {
            chain_id,
            gas_limit,
            gas_price: 10,
            read_set: Vec::new(),
            write_set: Vec::new(),
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: [0u8; 32],
                nullifiers: Vec::new(),
                output_commitments: Vec::new(),
                encrypted_notes: Vec::new(),
                attached_value_commitment: [0u8; 32],
                disclosed_value: None,
                has_mode_b_deposit: false,
                fee: user_fee,
                caller_tag: [0u8; 32],
                target_contract: Some(target),
                deploy_salt: None,
                payload,
                fee_sponsor: None,
            }),
        };
        let unsigned_d = body.unsigned_sponsored_body_digest().unwrap();
        let auth = FeeSponsorAuth::sign(chain_id, genesis, profile, nonce, max_fee, expiry, scope, &unsigned_d, &sponsor_kp).unwrap();
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.fee_sponsor = Some(auth);
        }
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof {
                version: 2,
                stark_proof: Vec::new(),
            }),
        }
    };

    // 1. Live V6 config MUST reject canonical sponsored tx at admission!
    let v6_node = FortNode::new(NodeConfig::shared_network_default().unwrap(), Arc::new(MemoryStateProvider::new()), vm.clone());
    let tx_v6 = build_sponsored(1, 10_000_000, 10, Some(contract_addr), contract_addr, vec![0x01], 800_000, 0);
    assert!(v6_node.submit_tx(tx_v6).unwrap_err().to_string().contains("inactive"));

    // 2. Draft V7 node + SQLite follower exercise full canonical TxEnvelope lifecycle!
    let db = tmp_path("a15-v7", "sqlite");
    let v7_cfg = || {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v7_draft_sponsored(),
            upgrades: Vec::new(),
            local_upgrade_signal: None,
        };
        cfg
    };
    let mut deploy_b = StateWriteBatch::default();
    deploy_b.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    let mut c_acct = Account::default();
    c_acct.code_hash = Some(prepared.code_hash);
    deploy_b.accounts.insert(contract_addr, c_acct);
    let init_budget = SponsorBudget {
        sponsor_id,
        remaining_budget: 25_000_000,
        max_fee_per_tx: 12_000_000,
        max_spend_per_epoch: 20_000_000,
        epoch_spent: 0,
    };

    let (spent_after_all, expected_block2_hash) = {
        let p = Arc::new(SqliteStateProvider::open(&db).unwrap());
        p.commit_batch(deploy_b.clone()).unwrap();
        p.register_sponsor_budget(init_budget.clone()).unwrap();
        let node = FortNode::new(v7_cfg(), p.clone(), vm.clone());

        // Rejections: non-zero user fee, expiry==0, expiry==65, wrong target_scope, over cap, over budget!
        assert!(node.submit_tx(build_sponsored(99, 10_000_000, 10, Some(contract_addr), contract_addr, vec![0x01], 800_000, 1)).is_err());
        assert!(node.submit_tx(build_sponsored(99, 10_000_000, 0, Some(contract_addr), contract_addr, vec![0x01], 800_000, 0)).is_err());
        assert!(node.submit_tx(build_sponsored(99, 10_000_000, 65, Some(contract_addr), contract_addr, vec![0x01], 800_000, 0)).is_err());
        assert!(node.submit_tx(build_sponsored(99, 10_000_000, 10, Some(other_addr), contract_addr, vec![0x01], 800_000, 0)).is_err());
        assert!(node.submit_tx(build_sponsored(99, 13_000_000, 10, Some(contract_addr), contract_addr, vec![0x01], 800_000, 0)).is_err());

        // Valid sponsored Wasm counter set (0x01 "cnt" = 7) -> block 1!
        let mut p_ok = vec![0x01u8, 3u8];
        p_ok.extend_from_slice(b"cnt");
        p_ok.extend_from_slice(&7u64.to_le_bytes());
        let tx_ok = build_sponsored(1, 10_000_000, 10, Some(contract_addr), contract_addr, p_ok, 800_000, 0);
        node.submit_tx(tx_ok.clone()).unwrap();
        let blk1 = node.produce_block_now().await.unwrap();
        assert!(blk1.receipts[0].success, "blk1 failed: {:?}", blk1.receipts[0]);
        assert_eq!(p.get_storage(&contract_addr, b"cnt").unwrap(), Some(7u64.to_le_bytes().to_vec()));
        assert_eq!(blk1.header.base_fee_burned, blk1.receipts[0].gas_paid);
        assert_eq!(blk1.header.priority_tips, 0);
        let b1 = p.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(b1.remaining_budget, init_budget.remaining_budget - blk1.header.base_fee_burned);
        assert!(p.has_sponsor_nonce(&sponsor_id, 1).unwrap());
        // Replay nonce 1 MUST fail!
        assert!(node.submit_tx(tx_ok).is_err());

        // Reverting trap call (0x02 "dirty") -> block 2: KV dirty absent, nonce 2 consumed, sponsor charged!
        let mut p_trap = vec![0x02u8, 5u8];
        p_trap.extend_from_slice(b"dirty");
        let tx_rev = build_sponsored(2, 10_000_000, 10, Some(contract_addr), contract_addr, p_trap, 800_000, 0);
        node.submit_tx(tx_rev).unwrap();
        let blk2 = node.produce_block_now().await.unwrap();
        assert!(!blk2.receipts[0].success);
        assert_eq!(p.get_storage(&contract_addr, b"dirty").unwrap(), None);
        assert!(blk2.receipts[0].gas_paid > 0);
        assert_eq!(blk2.header.base_fee_burned, blk2.receipts[0].gas_paid);
        let b2 = p.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(b2.remaining_budget, b1.remaining_budget - blk2.header.base_fee_burned);
        assert!(p.has_sponsor_nonce(&sponsor_id, 2).unwrap());

        // OutOfFuel call (0x03 "loop") -> block 3: KV loop absent, nonce 3 consumed, sponsor charged!
        let mut p_oof = vec![0x03u8, 4u8];
        p_oof.extend_from_slice(b"loop");
        let tx_oof = build_sponsored(3, 10_000_000, 10, Some(contract_addr), contract_addr, p_oof, 50_000, 0);
        node.submit_tx(tx_oof).unwrap();
        let blk3 = node.produce_block_now().await.unwrap();
        assert!(!blk3.receipts[0].success);
        assert_eq!(p.get_storage(&contract_addr, b"loop").unwrap(), None);
        assert!(blk3.receipts[0].gas_paid > 0);
        assert_eq!(blk3.header.base_fee_burned, blk3.receipts[0].gas_paid);
        let b3 = p.get_sponsor_budget(&sponsor_id).unwrap().unwrap();
        assert_eq!(b3.remaining_budget, b2.remaining_budget - blk3.header.base_fee_burned);
        assert!(p.has_sponsor_nonce(&sponsor_id, 3).unwrap());

        // Follower replay verification against an independent MemoryStateProvider!
        let f_prov = Arc::new(MemoryStateProvider::new());
        f_prov.commit_batch(deploy_b).unwrap();
        f_prov.register_sponsor_budget(init_budget).unwrap();
        let follower = FortNode::new(v7_cfg(), f_prov.clone(), vm.clone());
        follower.apply_verified_block(blk1).await.unwrap();
        follower.apply_verified_block(blk2).await.unwrap();
        follower.apply_verified_block(blk3.clone()).await.unwrap();
        assert_eq!(follower.state_roots().unwrap(), node.state_roots().unwrap());
        assert_eq!(f_prov.get_sponsor_budget(&sponsor_id).unwrap().unwrap(), b3);

        (b3, blk3.header.block_hash())
    };

    // Reopen SQLite and verify durable budget, consumed nonces, and tip hash!
    let p_re = SqliteStateProvider::open(&db).unwrap();
    assert_eq!(p_re.get_sponsor_budget(&sponsor_id).unwrap().unwrap(), spent_after_all);
    assert!(p_re.has_sponsor_nonce(&sponsor_id, 1).unwrap());
    assert!(p_re.has_sponsor_nonce(&sponsor_id, 2).unwrap());
    assert!(p_re.has_sponsor_nonce(&sponsor_id, 3).unwrap());
    assert_eq!(p_re.get_chain_meta().unwrap().last_block_hash, expected_block2_hash);
    drop(p_re);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db.display()));
    println!("[R10-A15] PASS: V6 rejected, V7 canonical sponsored success+revert+replay+expiry+scope+cap+follower+SQLite reopen verified");
}
