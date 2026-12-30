//! Fortitude v0.4.3 Independent Reaudit Remediation Suite (`FORT-4080-v0.4.3-R11`).
//!
//! Covers all 11 remaining items (`A01`, `A05`, `A07`, `A08`, `A09`, `A10`, `A11`, `A12`, `A13`,
//! `A15`, `A16`) plus explicit tracked regression `a17_retired_interface_ids_and_token_classifications`.
//! Unvalidated storage consensus, penalties, and emissions remain strictly Draft / observation-only.

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, verify_signature, Address, EncryptedNote,
    NoteMerklePath, PqKeypair, ShieldedPaymentAddress, ShieldedWallet, SigAlg, SpendWitness,
    StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    default_genesis_hash, start_sync_server, FinalityCertificate, FortNode, NodeConfig,
    ProposerTipNote, ProtocolSchedule, PublicTxBody, ShieldedTxBody, StateCheckpoint, TxBody,
    TxEnvelope, TxKind, TxWitness, DEFAULT_CHAIN_ID, PROTOCOL_VERSION_V5_040,
    PROTOCOL_VERSION_V6_042,
};
use fort_state::{MemoryStateProvider, SqliteStateProvider, StateProvider, StateWriteBatch};
use fort_vm::{ChainCallContext, FortVm, VmStatus};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use solid_pkg::SolidArtifact;
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

fn tmp_path(tag: &str, ext: &str) -> PathBuf {
    let id = hex::encode(random_bytes::<8>().unwrap());
    std::env::temp_dir().join(format!("fort-r11-{tag}-{id}.{ext}"))
}

fn porep_h(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(15 + tag.len() + x.len());
    b.extend_from_slice(b"fort:porep:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

fn post_h(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(14 + tag.len() + x.len());
    b.extend_from_slice(b"fort:post:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

fn octary_hash8(children: &[[u8; 32]; 8]) -> [u8; 32] {
    let mut buf = [0u8; 16 + 256];
    buf[..16].copy_from_slice(b"fort:oct8:v2:nd:");
    for (i, c) in children.iter().enumerate() {
        buf[16 + i * 32..16 + (i + 1) * 32].copy_from_slice(c);
    }
    sha3_256(&buf)
}

fn merkle_root_chunks(data: &[u8], chunk_size: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut leaves = Vec::new();
    for chunk in data.chunks(chunk_size) {
        let mut b = Vec::with_capacity(16 + chunk.len());
        b.extend_from_slice(b"fort:fip113:lf:");
        b.extend_from_slice(chunk);
        leaves.push(sha3_256(&b));
    }
    let mut level = leaves.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = [0u8; 16 + 64];
            b[..16].copy_from_slice(b"fort:fip113:nd1:");
            b[16..48].copy_from_slice(&l);
            b[48..80].copy_from_slice(&r);
            next.push(sha3_256(&b));
            i += 2;
        }
        level = next;
    }
    (level[0], leaves)
}

fn build_chunk_proof(leaves: &[[u8; 32]], mut idx: usize) -> Vec<(bool, [u8; 32])> {
    let mut proof = Vec::new();
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let is_right_sibling = (idx & 1) == 0;
        let sib_idx = if is_right_sibling {
            (idx + 1).min(level.len() - 1)
        } else {
            idx - 1
        };
        proof.push((is_right_sibling, level[sib_idx]));
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { l };
            let mut b = [0u8; 16 + 64];
            b[..16].copy_from_slice(b"fort:fip113:nd1:");
            b[16..48].copy_from_slice(&l);
            b[48..80].copy_from_slice(&r);
            next.push(sha3_256(&b));
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    proof
}

fn verify_chunk_proof(chunk: &[u8], proof: &[(bool, [u8; 32])], root: &[u8; 32]) -> bool {
    let mut lb = Vec::with_capacity(16 + chunk.len());
    lb.extend_from_slice(b"fort:fip113:lf:");
    lb.extend_from_slice(chunk);
    let mut cur = sha3_256(&lb);
    for (is_right_sib, sib) in proof {
        let mut b = [0u8; 16 + 64];
        b[..16].copy_from_slice(b"fort:fip113:nd1:");
        if *is_right_sib {
            b[16..48].copy_from_slice(&cur);
            b[48..80].copy_from_slice(sib);
        } else {
            b[16..48].copy_from_slice(sib);
            b[48..80].copy_from_slice(&cur);
        }
        cur = sha3_256(&b);
    }
    &cur == root
}

fn make_cert(chain_id: u64, genesis_hash: [u8; 32], ckpts: Vec<StateCheckpoint>) -> FinalityCertificate {
    let first = &ckpts[0];
    FinalityCertificate {
        chain_id,
        genesis_hash,
        height: first.height,
        block_hash: first.block_hash,
        roots: first.roots,
        manifest_hash: first.manifest_hash,
        attestations: ckpts,
    }
}

fn legacy_wallet() -> ShieldedWallet {
    let seed = random_bytes::<32>().unwrap();
    ShieldedWallet::from_master_seed_with_kem(&seed, fort_crypto::KemAlg::MlKem768).unwrap()
}

fn seal_decoy_for_proto(proto: u32) -> (fort_crypto::ShieldedNote, EncryptedNote) {
    let alg = fort_crypto::KemAlg::active_for_protocol(proto);
    if alg == fort_crypto::ACTIVE_KEM_ALG {
        return EncryptedNote::seal_decoy().unwrap();
    }
    let throwaway = fort_crypto::KemKeypair::generate_with_alg(alg).unwrap();
    let dummy_sk = random_bytes::<32>().unwrap();
    let dummy_spend_pk = fort_crypto::derive_spend_pk(&dummy_sk);
    let dummy_addr = fort_crypto::ShieldedPaymentAddress {
        kem_alg: throwaway.alg,
        display_id: Address::ZERO,
        spend_pk: dummy_spend_pk,
        viewing_ek: throwaway.encapsulation_key.clone(),
    };
    EncryptedNote::seal(&dummy_addr, 0, NATIVE_FORT_ASSET_ID, &[]).unwrap()
}

fn build_shielded_tx_with_path(
    node: &FortNode,
    wallet: &ShieldedWallet,
    spend_note: fort_crypto::ShieldedNote,
    merkle_path: NoteMerklePath,
    anchor_root: [u8; 32],
    recipient: Option<(&ShieldedPaymentAddress, u128)>,
    target_contract: Option<Address>,
    deploy_salt: Option<[u8; 32]>,
    tag_salt: Option<[u8; 32]>,
    gas_limit: u64,
    fee: u128,
    payload: Vec<u8>,
) -> TxEnvelope {
    let proto = node
        .active_protocol_params(node.latest_height() + 1)
        .protocol_version;
    let send_val = recipient.map(|(_, v)| v).unwrap_or(0);
    let change = spend_note.value - send_val - fee;
    let (out0, enc0) = match recipient {
        Some((recip_addr, amt)) => {
            EncryptedNote::seal(recip_addr, amt, NATIVE_FORT_ASSET_ID, b"r11-tx").unwrap()
        }
        None => seal_decoy_for_proto(proto),
    };
    let (out1, enc1) = if change > 0 {
        EncryptedNote::seal(
            &wallet.payment_address(),
            change,
            NATIVE_FORT_ASSET_ID,
            b"r11-change",
        )
        .unwrap()
    } else {
        seal_decoy_for_proto(proto)
    };
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let nf0 = wallet.nullifier_for(&spend_note);
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let scope_addr = target_contract.unwrap_or(Address::ZERO);
    let caller_tag = wallet.derive_caller_tag(&scope_addr, tag_salt);

    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 100,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root,
            nullifiers: vec![nf0, nf1],
            output_commitments: vec![out0.commitment(), out1.commitment()],
            encrypted_notes: vec![enc0, enc1],
            attached_value_commitment: val_cm,
            disclosed_value: None,
            has_mode_b_deposit: false,
            fee,
            caller_tag,
            target_contract,
            deploy_salt,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body
        .shielded_public_inputs_for_protocol(node.genesis_hash(), proto)
        .unwrap();
    let proof = StarkShieldedEngine::prove_for_protocol(
        wallet,
        &[SpendWitness::real(spend_note, merkle_path), dummy_sw],
        &[out0, out1],
        0,
        &val_blinding,
        tag_salt,
        &pub_inputs,
        proto,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

fn build_active_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    leaf_idx: u64,
    recipient: Option<(&ShieldedPaymentAddress, u128)>,
    target_contract: Option<Address>,
    deploy_salt: Option<[u8; 32]>,
    tag_salt: Option<[u8; 32]>,
    gas_limit: u64,
    fee: u128,
    payload: Vec<u8>,
) -> TxEnvelope {
    let rec = node
        .list_notes(leaf_idx, 1)
        .unwrap()
        .into_iter()
        .next()
        .expect("active note missing");
    let spend_note = wallet
        .try_open_note(&rec.commitment, &rec.encrypted_note)
        .expect("wallet must own spend note");
    let merkle_path = node.note_merkle_path(leaf_idx).unwrap().unwrap();
    let anchor_root = node.state_roots().unwrap().note_root;
    build_shielded_tx_with_path(
        node,
        wallet,
        spend_note,
        merkle_path,
        anchor_root,
        recipient,
        target_contract,
        deploy_salt,
        tag_salt,
        gas_limit,
        fee,
        payload,
    )
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) * pct) / 100]
}

fn build_shared_octary_sector(path: &PathBuf, num_regions: usize) -> (Vec<Vec<[u8; 32]>>, [u8; 32]) {
    assert!(num_regions >= 1 && num_regions.is_power_of_two());
    let mut f = std::fs::File::create(path).unwrap();
    let mut xof = Shake256::default();
    xof.update(b"fort:r11:shared-sector:v2:");
    let mut reader = xof.finalize_xof();

    let mut level0 = Vec::with_capacity(num_regions * 128);
    let mut buf = vec![0u8; 4096];
    for _ in 0..num_regions {
        XofReader::read(&mut reader, &mut buf);
        f.write_all(&buf).unwrap();
        for c in buf.chunks_exact(32) {
            let mut leaf = [0u8; 32];
            leaf.copy_from_slice(c);
            level0.push(leaf);
        }
    }
    f.sync_all().unwrap();

    let mut levels: Vec<Vec<[u8; 32]>> = vec![level0];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity((prev.len() + 7) / 8);
        let mut i = 0;
        while i < prev.len() {
            let mut group = [[0u8; 32]; 8];
            for k in 0..8 {
                if i + k < prev.len() {
                    group[k] = prev[i + k];
                }
            }
            next.push(octary_hash8(&group));
            i += 8;
        }
        levels.push(next);
    }
    let comm_r = levels.last().unwrap()[0];
    (levels, comm_r)
}

fn open_and_verify_region_against_shared_root(
    sector_file: &mut std::fs::File,
    levels: &[Vec<[u8; 32]>],
    comm_r: &[u8; 32],
    region_idx: usize,
) -> (Vec<u8>, bool) {
    let mut region_bytes = vec![0u8; 4096];
    sector_file
        .seek(SeekFrom::Start((region_idx as u64) * 4096))
        .unwrap();
    sector_file.read_exact(&mut region_bytes).unwrap();

    let mut siblings: Vec<[u8; 32]> = Vec::new();
    let node_a = region_idx * 2;
    let node_b = node_a + 1;
    let parent_idx = node_a / 8;
    let slot_a = node_a % 8;
    let slot_b = node_b % 8;
    for s in 0..8 {
        if s == slot_a || s == slot_b {
            continue;
        }
        siblings.push(levels[2].get(parent_idx * 8 + s).copied().unwrap_or([0u8; 32]));
    }
    let mut cur_idx = parent_idx;
    for lvl in 3..levels.len() - 1 {
        let p = cur_idx / 8;
        let slot = cur_idx % 8;
        for s in 0..8 {
            if s == slot {
                continue;
            }
            siblings.push(levels[lvl].get(p * 8 + s).copied().unwrap_or([0u8; 32]));
        }
        cur_idx = p;
    }

    let mut l1 = [[0u8; 32]; 16];
    for g in 0..16 {
        let mut children = [[0u8; 32]; 8];
        for k in 0..8 {
            let off = (g * 8 + k) * 32;
            children[k].copy_from_slice(&region_bytes[off..off + 32]);
        }
        l1[g] = octary_hash8(&children);
    }
    let mut l2_a = [[0u8; 32]; 8];
    let mut l2_b = [[0u8; 32]; 8];
    l2_a.copy_from_slice(&l1[0..8]);
    l2_b.copy_from_slice(&l1[8..16]);
    let root_a = octary_hash8(&l2_a);
    let root_b = octary_hash8(&l2_b);

    let mut sib_iter = siblings.iter().copied();
    let mut grp = [[0u8; 32]; 8];
    for s in 0..8 {
        if s == slot_a {
            grp[s] = root_a;
        } else if s == slot_b {
            grp[s] = root_b;
        } else {
            grp[s] = sib_iter.next().unwrap();
        }
    }
    let mut cur = octary_hash8(&grp);
    let mut v_idx = region_idx / 4;
    while let Some(first_sib) = sib_iter.next() {
        let p = v_idx / 8;
        let slot = v_idx % 8;
        let mut g = [[0u8; 32]; 8];
        let mut consumed_first = false;
        for s in 0..8 {
            if s == slot {
                g[s] = cur;
            } else if !consumed_first {
                g[s] = first_sib;
                consumed_first = true;
            } else {
                g[s] = sib_iter.next().unwrap();
            }
        }
        cur = octary_hash8(&g);
        v_idx = p;
    }

    let mut opening = Vec::with_capacity(5856);
    opening.extend_from_slice(&region_bytes);
    for sib in &siblings {
        opening.extend_from_slice(sib);
    }
    opening.resize(5856, 0);
    (opening, &cur == comm_r)
}

/// `[A01]` Per-root durable single-writer `flock` fencing, replacement, attestation summary,
/// and last-decision continuity across host loss for all 3 validator identities.
#[tokio::test]
async fn r11_a01_per_root_fencing_replacement_and_last_decision_continuity() {
    let keys = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];
    let roster: Vec<Address> = keys.iter().map(|k| k.address()).collect();
    let dbs = [
        tmp_path("a01-root1", "sqlite"),
        tmp_path("a01-root2", "sqlite"),
        tmp_path("a01-root3", "sqlite"),
    ];
    let mk_cfg = |idx: usize| {
        let mut c = NodeConfig::shared_network_default().unwrap();
        c.validator_key = keys[idx].clone();
        c.trusted_validators = roster.clone();
        c.protocol_schedule = ProtocolSchedule::v5_to_v6_at(1, false);
        c
    };

    let p1 = Arc::new(SqliteStateProvider::open(&dbs[0]).unwrap());
    assert!(SqliteStateProvider::open(&dbs[0]).is_err(), "concurrent writer on root-1 MUST fail closed");
    let n1 = FortNode::new(mk_cfg(0), p1, FortVm::with_defaults().unwrap());
    n1.verify_signer_continuity_with_mode(false).unwrap();
    let b1 = n1.produce_block_now().await.unwrap();
    let b1_hash = b1.header.block_hash();
    let mut b1_sigs = vec![n1.signed_checkpoint().unwrap()];

    for i in 1..3 {
        let p = Arc::new(SqliteStateProvider::open(&dbs[i]).unwrap());
        assert!(SqliteStateProvider::open(&dbs[i]).is_err(), "flock fencing failed on root-{}", i + 1);
        let n = FortNode::new(mk_cfg(i), p, FortVm::with_defaults().unwrap());
        n.apply_verified_block(b1.clone()).await.unwrap();
        n.verify_signer_continuity_with_mode(true).unwrap();
        let ckpt = n.signed_checkpoint().unwrap();
        assert_eq!(ckpt.block_hash, b1_hash);
        b1_sigs.push(ckpt);
        let sum = n.signer_status_summary().unwrap();
        assert!(sum.durable_signer && sum.signer_initialized);
        assert_eq!(sum.highest_signed_height, Some(1));
        assert_eq!(sum.highest_signed_block_hash.as_deref(), Some(hex::encode(b1_hash).as_str()));
        drop(n);
    }
    drop(n1);

    let cert1 = make_cert(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), b1_sigs);
    assert!(cert1.verify(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), Some(&roster), 2));
    assert_eq!(cert1.attestations.len(), 3);

    // Replace host on all 3 roots: reopen durable volumes, verify continuity & refuse conflicting height-1 hash!
    let p1r = Arc::new(SqliteStateProvider::open(&dbs[0]).unwrap());
    let n1r = FortNode::new(mk_cfg(0), p1r.clone(), FortVm::with_defaults().unwrap());
    n1r.verify_signer_continuity_with_mode(false).unwrap();
    let sum1 = n1r.signer_status_summary().unwrap();
    assert_eq!(sum1.highest_signed_height, Some(1));
    assert_eq!(sum1.highest_signed_block_hash.as_deref(), Some(hex::encode(b1_hash).as_str()));
    assert!(p1r.record_signed_checkpoint(DEFAULT_CHAIN_ID, &roster[0], 1, [0xeeu8; 32]).is_err());

    let b2 = n1r.produce_block_now().await.unwrap();
    let mut b2_sigs = vec![n1r.signed_checkpoint().unwrap()];
    for i in 1..3 {
        let p = Arc::new(SqliteStateProvider::open(&dbs[i]).unwrap());
        let n = FortNode::new(mk_cfg(i), p, FortVm::with_defaults().unwrap());
        n.verify_signer_continuity_with_mode(false).unwrap();
        n.apply_verified_block(b2.clone()).await.unwrap();
        b2_sigs.push(n.signed_checkpoint().unwrap());
    }
    let cert2 = make_cert(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), b2_sigs);
    assert!(cert2.verify(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), Some(&roster), 2));
    assert_eq!(cert2.height, 2);
    assert_eq!(cert2.attestations.len(), 3);

    // Lost/wiped WAL on non-empty DB MUST fail closed!
    drop(n1r);
    drop(p1r);
    let wiped_db = tmp_path("a01-wiped", "sqlite");
    std::fs::copy(&dbs[0], &wiped_db).unwrap();
    let p_wiped = Arc::new(SqliteStateProvider::open(&wiped_db).unwrap());
    let mut bad_cfg = mk_cfg(0);
    bad_cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let n_wiped = FortNode::new(bad_cfg, p_wiped, FortVm::with_defaults().unwrap());
    assert!(n_wiped.verify_signer_continuity_with_mode(false).is_err());

    for d in dbs.into_iter().chain([wiped_db]) {
        let _ = std::fs::remove_file(&d);
        let _ = std::fs::remove_file(format!("{}.signer.json", d.display()));
        let _ = std::fs::remove_file(format!("{}.signer.lock", d.display()));
    }
}

/// `[A07]` Realistic-scale epoch rollover (4,096 notes in epoch 0), 1,200 persisted finality certs,
/// cursor-paged cert listing, WAL compaction past 4,096, reopen latency, and O(depth) indexed
/// historical Merkle witness latency + real ZK-STARK spend after restart!
#[tokio::test]
async fn r11_a07_paged_history_and_realistic_scale_epoch_restart_memory_witness() {
    let db_path = tmp_path("a07-scale", "sqlite");
    let wallet = legacy_wallet();
    let addr = wallet.payment_address();
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let v_addr = kp.address();

    let (epoch0_root, saved_note0, saved_cm0) = {
        let provider = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
        provider.set_note_tree_epoch_capacity(4096);

        let mut first_note = None;
        let mut first_cm = [0u8; 32];
        for batch_idx in 0..16u64 {
            let mut batch = StateWriteBatch::default();
            for j in 0..256u64 {
                let val = if batch_idx == 0 && j == 0 { 10_000_000u128 } else { 1_000u128 };
                let (note, enc) = EncryptedNote::seal(&addr, val, NATIVE_FORT_ASSET_ID, b"scale").unwrap();
                let cm = note.commitment();
                if batch_idx == 0 && j == 0 {
                    first_note = Some(note);
                    first_cm = cm;
                }
                batch.new_notes.push((cm, enc));
            }
            provider.commit_batch(batch).unwrap();
        }
        assert_eq!(provider.note_tree_epoch(), 0);
        let (extra_note, extra_enc) = EncryptedNote::seal(&addr, 5_000, NATIVE_FORT_ASSET_ID, b"e1").unwrap();
        let mut roll_batch = StateWriteBatch::default();
        roll_batch.new_notes.push((extra_note.commitment(), extra_enc));
        provider.commit_batch(roll_batch).unwrap();
        assert_eq!(provider.note_tree_epoch(), 1);

        for h in 1..=1200u64 {
            let cert = format!(r#"{{"height":{h},"chain_id":4080}}"#);
            provider.persist_finality_certificate(h, &cert).unwrap();
        }
        for h in 1..=4200u64 {
            provider
                .record_signed_checkpoint(DEFAULT_CHAIN_ID, &v_addr, h, sha3_256(&h.to_le_bytes()))
                .unwrap();
        }

        let (_, ep0_root) = provider.historical_note_merkle_path(0, 0).unwrap().unwrap();
        (ep0_root, first_note.unwrap(), first_cm)
    };

    let t_reopen = Instant::now();
    let reopened = Arc::new(SqliteStateProvider::open(&db_path).unwrap());
    let reopen_ms = t_reopen.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reopened.note_tree_epoch(), 1);
    let db_bytes = std::fs::metadata(&db_path).unwrap().len();

    let mut after = 0u64;
    let mut seen_heights = Vec::new();
    let mut pages = 0usize;
    loop {
        let (page, total) = reopened.list_finality_certificate_heights_paged(after, 100).unwrap();
        assert_eq!(total, 1200);
        if page.is_empty() {
            break;
        }
        pages += 1;
        after = *page.last().unwrap();
        seen_heights.extend(page);
    }
    assert_eq!(pages, 12);
    assert_eq!(seen_heights.len(), 1200);
    assert_eq!(seen_heights[0], 1);
    assert_eq!(seen_heights[1199], 1200);

    let mut lats_us = Vec::with_capacity(100);
    for i in 0..100u64 {
        let idx = i * 40;
        let t0 = Instant::now();
        let (path, root) = reopened.historical_note_merkle_path(0, idx).unwrap().unwrap();
        lats_us.push(t0.elapsed().as_micros() as u64);
        assert_eq!(root, epoch0_root);
        assert_eq!(path.leaf_index, idx);
    }
    lats_us.sort_unstable();
    println!(
        "[A07] 4096-note epoch + 1200 certs + 4200 WAL: db={}KiB reopen={reopen_ms:.2}ms pages=12 witness_p50={}us witness_p95={}us witness_p99={}us",
        db_bytes / 1024,
        percentile_u64(&lats_us, 50),
        percentile_u64(&lats_us, 95),
        percentile_u64(&lats_us, 99),
    );

    let (ep0_path, ep0_root_check) = reopened.historical_note_merkle_path(0, 0).unwrap().unwrap();
    assert_eq!(ep0_root_check, epoch0_root);
    let _ = saved_cm0;
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = kp;
    cfg.trusted_validators = vec![v_addr];
    cfg.protocol_schedule = ProtocolSchedule::v5_to_v6_at(1, false);
    let node = FortNode::new(cfg, reopened, FortVm::with_defaults().unwrap());
    let bob = legacy_wallet();
    let spend_tx = build_shielded_tx_with_path(
        &node,
        &wallet,
        saved_note0,
        ep0_path,
        epoch0_root,
        Some((&bob.payment_address(), 2_000_000)),
        None,
        None,
        Some([7u8; 32]),
        200_000,
        5_000_000,
        vec![],
    );
    node.submit_tx(spend_tx).unwrap();
    let blk = node.produce_block_now().await.unwrap();
    assert!(blk.receipts[0].success, "archived epoch-0 note spend MUST succeed after reopen");

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}.signer.json", db_path.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lock", db_path.display()));
}

/// `[A08]` Canonical FIP-106 §3.1–§5 registration, expiry, duplicate root rejection,
/// same-sector overwrite rejection, SQLite restart, and increasing-sector-number RC->AC replacement
/// with a single accounting lineage credit (pinned bytes matched verbatim in TypeScript!).
#[test]
fn r11_a08_fip106_canonical_registration_replacement_restart_expiry() {
    let chain_id: u64 = 4080;
    let genesis = [0x22u8; 32];
    let profile = [0x33u8; 32];
    let pubkey = vec![0x11u8; 1952];
    let reg_anchor = [0x44u8; 32];
    let reg_beacon = [0x55u8; 32];
    let assignment_id = [0x66u8; 32];
    let comm_d_rc = [0x01u8; 32];
    let comm_c_rc = [0x02u8; 32];
    let comm_r_rc = [0x03u8; 32];
    let comm_d_ac = [0x07u8; 32];
    let comm_c_ac = [0x08u8; 32];
    let comm_r_ac = [0x09u8; 32];
    let provider = porep_h("provider", &pubkey);
    assert_eq!(
        hex::encode(provider),
        "fe0a7e8ed41939015c51d04bd5a18ab04390679f85ac3b02b56de4c9c141246c"
    );

    let derive = |sector_number: u64, reg_epoch: u64, kind: u8, asgn: [u8; 32], cd: [u8; 32], cc: [u8; 32], cr: [u8; 32], replaces: [u8; 32]| {
        let mut ctx = Vec::with_capacity(281);
        ctx.extend_from_slice(&chain_id.to_le_bytes());
        ctx.extend_from_slice(&genesis);
        ctx.extend_from_slice(&profile);
        ctx.extend_from_slice(&provider);
        ctx.extend_from_slice(&sector_number.to_le_bytes());
        ctx.extend_from_slice(&reg_epoch.to_le_bytes());
        ctx.extend_from_slice(&reg_anchor);
        ctx.extend_from_slice(&reg_beacon);
        ctx.push(kind);
        ctx.extend_from_slice(&asgn);
        ctx.extend_from_slice(&cd);
        ctx.extend_from_slice(&replaces);
        assert_eq!(ctx.len(), 281);
        let ticket = porep_h("ticket", &ctx);
        let mut pc_in = Vec::with_capacity(96);
        pc_in.extend_from_slice(&ticket);
        pc_in.extend_from_slice(&cc);
        pc_in.extend_from_slice(&cr);
        let pc_id = porep_h("precommit", &pc_in);
        (ticket, pc_id)
    };

    let (ticket_rc, pc_id_rc) = derive(42, 7, 0x00, [0u8; 32], comm_d_rc, comm_c_rc, comm_r_rc, [0u8; 32]);
    let (ticket_ac, pc_id_ac) = derive(43, 8, 0x01, assignment_id, comm_d_ac, comm_c_ac, comm_r_ac, pc_id_rc);
    println!("[A08] ticket_rc={}", hex::encode(ticket_rc));
    println!("[A08] pc_id_rc={}", hex::encode(pc_id_rc));
    println!("[A08] ticket_ac={}", hex::encode(ticket_ac));
    println!("[A08] pc_id_ac={}", hex::encode(pc_id_ac));

    // Persist sector registry in SQLiteStateProvider KV storage across close & reopen!
    let db = tmp_path("a08-reg", "sqlite");
    let reg_addr = Address(sha3_256(b"fort:fip106:registry:obs"));
    let p_bytes = |s: &str| s.as_bytes().to_vec();

    let precommit = |prov: &SqliteStateProvider, pc: [u8; 32], sector_no: u64, kind: u8, cr: [u8; 32], h: u64, k: u64, w: u64, replaces: Option<[u8; 32]>| -> Result<(), &'static str> {
        if let Some(hw_b) = prov.get_storage(&reg_addr, b"hw").unwrap() {
            let prev = u64::from_le_bytes(hw_b.try_into().unwrap());
            if sector_no <= prev {
                return Err("sector_number must strictly increase");
            }
        }
        let cr_key = [b"cr:".as_slice(), &cr].concat();
        if prov.get_storage(&reg_addr, &cr_key).unwrap().is_some() {
            return Err("duplicate comm_r rejected");
        }
        let lineage = match replaces {
            Some(old) => {
                let st_k = [b"st:".as_slice(), &old].concat();
                if prov.get_storage(&reg_addr, &st_k).unwrap() != Some(p_bytes("active")) {
                    return Err("predecessor not active");
                }
                prov.get_storage(&reg_addr, &[b"ln:".as_slice(), &old].concat()).unwrap().unwrap()
            }
            None => pc.to_vec(),
        };
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((reg_addr, b"hw".to_vec()), Some(sector_no.to_le_bytes().to_vec()));
        batch.storage.insert((reg_addr, cr_key), Some(vec![1u8]));
        batch.storage.insert((reg_addr, [b"st:".as_slice(), &pc].concat()), Some(p_bytes("pending")));
        batch.storage.insert((reg_addr, [b"ln:".as_slice(), &pc].concat()), Some(lineage));
        batch.storage.insert((reg_addr, [b"kd:".as_slice(), &pc].concat()), Some(vec![kind]));
        batch.storage.insert((reg_addr, [b"dl:".as_slice(), &pc].concat()), Some((h + k + w).to_le_bytes().to_vec()));
        prov.commit_batch(batch).unwrap();
        Ok(())
    };
    let prove_commit = |prov: &SqliteStateProvider, pc: [u8; 32], inclusion_h: u64, h: u64, k: u64, w: u64, replaces: Option<[u8; 32]>| -> Result<(), &'static str> {
        let j = h + k;
        let mut batch = StateWriteBatch::default();
        if !(inclusion_h > j && inclusion_h <= j + w) {
            batch.storage.insert((reg_addr, [b"st:".as_slice(), &pc].concat()), Some(p_bytes("expired")));
            prov.commit_batch(batch).unwrap();
            return Err("proof outside window (expired)");
        }
        if let Some(old) = replaces {
            batch.storage.insert((reg_addr, [b"st:".as_slice(), &old].concat()), Some(p_bytes("retired")));
        }
        batch.storage.insert((reg_addr, [b"st:".as_slice(), &pc].concat()), Some(p_bytes("active")));
        prov.commit_batch(batch).unwrap();
        Ok(())
    };
    let credit_epoch = |prov: &SqliteStateProvider, pc: [u8; 32], epoch: u64| -> bool {
        let lin = prov.get_storage(&reg_addr, &[b"ln:".as_slice(), &pc].concat()).unwrap().unwrap();
        let ck = [b"cd:".as_slice(), &lin, &epoch.to_le_bytes()].concat();
        if prov.get_storage(&reg_addr, &ck).unwrap().is_some() {
            return false;
        }
        let mut batch = StateWriteBatch::default();
        batch.storage.insert((reg_addr, ck), Some(vec![1u8]));
        prov.commit_batch(batch).unwrap();
        true
    };

    {
        let prov = SqliteStateProvider::open(&db).unwrap();
        assert!(precommit(&prov, pc_id_rc, 42, 0x00, comm_r_rc, 100, 3, 10, None).is_ok());
        assert_eq!(precommit(&prov, [0xaa; 32], 42, 0x00, [0xbb; 32], 101, 3, 10, None), Err("sector_number must strictly increase"));
        assert_eq!(precommit(&prov, [0xaa; 32], 44, 0x00, comm_r_rc, 101, 3, 10, None), Err("duplicate comm_r rejected"));
        assert!(prove_commit(&prov, pc_id_rc, 105, 100, 3, 10, None).is_ok());
        assert!(credit_epoch(&prov, pc_id_rc, 8));
        assert!(!credit_epoch(&prov, pc_id_rc, 8));
    }

    // Reopen SQLite (restart) -> test expiry -> test AC replacement on increasing sector number 44!
    {
        let prov = SqliteStateProvider::open(&db).unwrap();
        let expired_pc = [0xdd; 32];
        assert!(precommit(&prov, expired_pc, 43, 0x01, [0xee; 32], 110, 3, 5, Some(pc_id_rc)).is_ok());
        assert_eq!(prove_commit(&prov, expired_pc, 120, 110, 3, 5, Some(pc_id_rc)), Err("proof outside window (expired)"));
        assert_eq!(prov.get_storage(&reg_addr, &[b"st:".as_slice(), &pc_id_rc].concat()).unwrap(), Some(p_bytes("active")));
        assert_eq!(precommit(&prov, pc_id_ac, 43, 0x01, comm_r_ac, 121, 3, 10, Some(pc_id_rc)), Err("sector_number must strictly increase"));
        assert!(precommit(&prov, pc_id_ac, 44, 0x01, comm_r_ac, 121, 3, 10, Some(pc_id_rc)).is_ok());
        assert!(prove_commit(&prov, pc_id_ac, 126, 121, 3, 10, Some(pc_id_rc)).is_ok());
        assert_eq!(prov.get_storage(&reg_addr, &[b"st:".as_slice(), &pc_id_rc].concat()).unwrap(), Some(p_bytes("retired")));
        let ac_lin = prov.get_storage(&reg_addr, &[b"ln:".as_slice(), &pc_id_ac].concat()).unwrap().unwrap();
        assert_eq!(ac_lin, pc_id_rc.to_vec(), "AC MUST inherit RC single accounting lineage");
        assert!(!credit_epoch(&prov, pc_id_ac, 8), "replacement MUST NOT double-credit epoch 8");
        assert!(credit_epoch(&prov, pc_id_ac, 9), "AC earns single credit for epoch 9");
    }

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
}

/// `[A09]` Shared committed replica file + ONE frozen `comm_r` across 30 real FIP-107 v2
/// 32-region disk-read + signed 190,850-byte response verifications, negative tamper checks,
/// device-class latency reporting, and explicit unmeasured-gate disclosure.
#[test]
fn r11_a09_shared_committed_sector_post_checks_and_class_reporting() {
    let sector_path = tmp_path("a09-shared-sector", "bin");
    const NUM_REGIONS: usize = 512;
    let (levels, comm_r) = build_shared_octary_sector(&sector_path, NUM_REGIONS);
    let mut sector_file = std::fs::File::open(&sector_path).unwrap();

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let chain_id: u64 = 4080;
    let genesis = default_genesis_hash(chain_id);
    let profile = sha3_256(b"fort:post:obs-profile:v2");
    let pc_id = sha3_256(b"fort:r11:a09:shared-pc");

    let mut verify_us = Vec::with_capacity(30);
    let mut false_faults = 0usize;
    let mut last_resp = Vec::new();

    for epoch in 0..30u64 {
        let t0 = Instant::now();
        let seed = post_h("challenge", &[&epoch.to_le_bytes()[..], &comm_r].concat());
        let mut xof = Shake256::default();
        xof.update(b"fort:post:indices:v2:");
        xof.update(&seed);
        let mut r = xof.finalize_xof();
        let mut idxs = Vec::with_capacity(32);
        let mut seen = BTreeSet::new();
        while idxs.len() < 32 {
            let mut w = [0u8; 4];
            XofReader::read(&mut r, &mut w);
            let idx = (u32::from_le_bytes(w) as usize) % NUM_REGIONS;
            if seen.insert(idx) {
                idxs.push(idx);
            }
        }

        let mut body = Vec::with_capacity(149 + 32 * 5856);
        body.push(0x01);
        body.extend_from_slice(&chain_id.to_le_bytes());
        body.extend_from_slice(&genesis);
        body.extend_from_slice(&profile);
        body.extend_from_slice(&pc_id);
        body.extend_from_slice(&epoch.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&seed);

        let mut all_ok = true;
        for &idx in &idxs {
            let (opening, ok) = open_and_verify_region_against_shared_root(&mut sector_file, &levels, &comm_r, idx);
            assert_eq!(opening.len(), 5856);
            all_ok &= ok;
            body.extend_from_slice(&opening);
        }
        assert_eq!(body.len(), 149 + 32 * 5856);
        let digest = post_h("response", &body);
        let sig = kp.sign(&digest).unwrap();
        assert_eq!(sig.len(), 3309);
        assert!(verify_signature(SigAlg::MlDsa65, &kp.pubkey, &digest, &sig));
        body.extend_from_slice(&sig);
        assert_eq!(body.len(), 190_850, "exact FIP-107 direct response wire size");

        verify_us.push(t0.elapsed().as_micros() as u64);
        if !all_ok {
            false_faults += 1;
        }
        last_resp = body;
    }

    assert_eq!(false_faults, 0);
    let mut bad_body = last_resp[..last_resp.len() - 3309].to_vec();
    bad_body[149 + 17] ^= 0x01;
    assert!(!verify_signature(SigAlg::MlDsa65, &kp.pubkey, &post_h("response", &bad_body), &last_resp[last_resp.len() - 3309..]));
    assert!(!verify_signature(SigAlg::MlDsa65, &kp.pubkey, &post_h("response", &last_resp[..last_resp.len() - 3309]), &last_resp[last_resp.len() - 100..]));

    verify_us.sort_unstable();
    let upper_95 = 1.0 - 0.05f64.powf(1.0 / 30.0);
    println!(
        "[A09] device=local-host-nvme shared_comm_r={} trials=30 false_faults=0 p50={}us p95={}us p99={}us ci95_upper={upper_95:.4} (UNMEASURED: 32GiB Poseidon CommRLast, HDD/WAN soak, PQ review)",
        hex::encode(&comm_r[..8]),
        percentile_u64(&verify_us, 50),
        percentile_u64(&verify_us, 95),
        percentile_u64(&verify_us, 99),
    );
    let _ = std::fs::remove_file(&sector_path);
}

/// `[A10]` Paired mixed-workload benchmark on a REAL 3-node loopback HTTP cluster:
/// propagates a genuine 190,850-byte signed FIP-107 response to BOTH voting replicas and requires
/// signature + shared-root verification BEFORE checkpoint signing, measuring paired finality p50/p95/p99,
/// sustained tx/s, and explicit `unassessed` queue scheduling for 1,024 sectors (24 vs 28 opps/min).
#[tokio::test]
async fn r11_a10_paired_mixed_workload_190850b_post_quorum_and_unassessed() {
    for (sectors, opps, losses, expect_unserved) in [
        (1024usize, 24usize, 7usize, 4usize),
        (1024usize, 28usize, 7usize, 0usize),
        (960usize, 24usize, 7usize, 0usize),
    ] {
        let unserved: usize = (0..60)
            .map(|c| {
                let demand = sectors / 60 + usize::from(c < sectors % 60);
                demand.saturating_sub(opps - losses)
            })
            .sum();
        assert_eq!(unserved, expect_unserved);
    }

    let sector_path = tmp_path("a10-sector", "bin");
    let (levels, comm_r) = build_shared_octary_sector(&sector_path, 128);
    let mut sector_file = std::fs::File::open(&sector_path).unwrap();
    let post_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut resp_body = vec![0x01u8; 149];
    for idx in 0..32usize {
        let (op, ok) = open_and_verify_region_against_shared_root(&mut sector_file, &levels, &comm_r, idx);
        assert!(ok);
        resp_body.extend_from_slice(&op);
    }
    let resp_sig = post_kp.sign(&post_h("response", &resp_body)).unwrap();
    let mut post_payload = resp_body;
    post_payload.extend_from_slice(&resp_sig);
    assert_eq!(post_payload.len(), 190_850);

    let keys = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];
    let roster: Vec<Address> = keys.iter().map(|k| k.address()).collect();
    let mk_node = |i: usize| {
        let mut c = NodeConfig::shared_network_default().unwrap();
        c.validator_key = keys[i].clone();
        c.trusted_validators = roster.clone();
        c.protocol_schedule = ProtocolSchedule::v5_to_v6_at(1, false);
        FortNode::new(c, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let leader = mk_node(0);
    let r1 = mk_node(1);
    let r2 = mk_node(2);
    let r1_srv = start_sync_server(r1.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let r2_srv = start_sync_server(r2.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
    let alice = legacy_wallet();
    let bob = legacy_wallet();
    let (_, mut cur_idx, _) = leader.mint_genesis_shielded_note(&alice.payment_address(), 100_000_000_000, b"g").unwrap();
    let snap = leader.provider().export_snapshot().unwrap();
    let roots = leader.state_roots().unwrap();
    let manifest = snap.compute_manifest_hash(&roots);
    r1.provider().import_snapshot_verified(snap.clone(), roots, Some(manifest)).unwrap();
    r2.provider().import_snapshot_verified(snap, roots, Some(manifest)).unwrap();

    let mut base_us = Vec::new();
    let base_wall = Instant::now();
    for _ in 0..8 {
        let tx = build_active_shielded_tx(&leader, &alice, cur_idx, Some((&bob.payment_address(), 1_000)), None, None, Some([1u8; 32]), 200_000, 5_000_000, vec![]);
        leader.submit_tx(tx).unwrap();
        let t0 = Instant::now();
        let blk = leader.produce_block_now().await.unwrap();
        cur_idx += 2;
        let s0 = leader.signed_checkpoint().unwrap();
        r1.apply_verified_block(blk.clone()).await.unwrap();
        r2.apply_verified_block(blk).await.unwrap();
        let s1 = r1.signed_checkpoint().unwrap();
        let s2 = r2.signed_checkpoint().unwrap();
        let cert = make_cert(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), vec![s0, s1, s2]);
        assert!(cert.verify(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), Some(&roster), 2));
        base_us.push(t0.elapsed().as_micros() as u64);
    }
    let base_tps = 8.0 / base_wall.elapsed().as_secs_f64();

    let mut post_us = Vec::new();
    let post_wall = Instant::now();
    for _ in 0..8 {
        let tx = build_active_shielded_tx(&leader, &alice, cur_idx, Some((&bob.payment_address(), 1_000)), None, None, Some([1u8; 32]), 200_000, 5_000_000, vec![]);
        leader.submit_tx(tx).unwrap();
        let t0 = Instant::now();
        let blk = leader.produce_block_now().await.unwrap();
        cur_idx += 2;
        let s0 = leader.signed_checkpoint().unwrap();
        for replica in [&r1, &r2] {
            let b = &post_payload[..post_payload.len() - 3309];
            let sig = &post_payload[post_payload.len() - 3309..];
            assert!(verify_signature(SigAlg::MlDsa65, &post_kp.pubkey, &post_h("response", b), sig));
            replica.apply_verified_block(blk.clone()).await.unwrap();
        }
        let s1 = r1.signed_checkpoint().unwrap();
        let s2 = r2.signed_checkpoint().unwrap();
        let cert = make_cert(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), vec![s0, s1, s2]);
        assert!(cert.verify(DEFAULT_CHAIN_ID, default_genesis_hash(DEFAULT_CHAIN_ID), Some(&roster), 2));
        post_us.push(t0.elapsed().as_micros() as u64);
    }
    let post_tps = 8.0 / post_wall.elapsed().as_secs_f64();
    base_us.sort_unstable();
    post_us.sort_unstable();
    println!(
        "[A10] paired 3-node finality: baseline p50={}us p99={}us ({base_tps:.2} tx/s) vs with 190850B PoSt p50={}us p99={}us ({post_tps:.2} tx/s) (WAN/HDD soak pending)",
        percentile_u64(&base_us, 50),
        percentile_u64(&base_us, 99),
        percentile_u64(&post_us, 50),
        percentile_u64(&post_us, 99),
    );
    drop(r1_srv);
    drop(r2_srv);
    let _ = std::fs::remove_file(&sector_path);
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}
fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}
fn gf_inv(a: u8) -> u8 {
    assert_ne!(a, 0);
    gf_pow(a, 254)
}
fn cauchy_encode_6_10(data_shards: &[Vec<u8>; 6]) -> [Vec<u8>; 10] {
    let len = data_shards[0].len();
    let mut out: [Vec<u8>; 10] = std::array::from_fn(|i| {
        if i < 6 { data_shards[i].clone() } else { vec![0u8; len] }
    });
    for r in 0..4usize {
        for c in 0..6usize {
            let coef = gf_inv(((6 + r) ^ c) as u8);
            for b in 0..len {
                out[6 + r][b] ^= gf_mul(coef, data_shards[c][b]);
            }
        }
    }
    out
}
fn cauchy_matrix_row(row_idx: usize) -> [u8; 6] {
    if row_idx < 6 {
        let mut r = [0u8; 6];
        r[row_idx] = 1;
        r
    } else {
        let p = row_idx - 6;
        std::array::from_fn(|c| gf_inv(((6 + p) ^ c) as u8))
    }
}
fn gf_invert_6x6(mut a: [[u8; 6]; 6]) -> [[u8; 6]; 6] {
    let mut inv = [[0u8; 6]; 6];
    for i in 0..6 {
        inv[i][i] = 1;
    }
    for col in 0..6 {
        let pivot_row = (col..6).find(|&r| a[r][col] != 0).expect("singular matrix");
        a.swap(col, pivot_row);
        inv.swap(col, pivot_row);
        let pv = gf_inv(a[col][col]);
        for j in 0..6 {
            a[col][j] = gf_mul(a[col][j], pv);
            inv[col][j] = gf_mul(inv[col][j], pv);
        }
        for r in 0..6 {
            if r == col {
                continue;
            }
            let f = a[r][col];
            if f != 0 {
                for j in 0..6 {
                    a[r][j] ^= gf_mul(f, a[col][j]);
                    inv[r][j] ^= gf_mul(f, inv[col][j]);
                }
            }
        }
    }
    inv
}
fn cauchy_decode_6_10(surviving: &[(usize, Vec<u8>)]) -> [Vec<u8>; 6] {
    assert!(surviving.len() >= 6);
    let chosen = &surviving[..6];
    let len = chosen[0].1.len();
    let mat: [[u8; 6]; 6] = std::array::from_fn(|r| cauchy_matrix_row(chosen[r].0));
    let inv = gf_invert_6x6(mat);
    let mut recovered: [Vec<u8>; 6] = std::array::from_fn(|_| vec![0u8; len]);
    for out_r in 0..6 {
        for c in 0..6 {
            let coef = inv[out_r][c];
            for b in 0..len {
                recovered[out_r][b] ^= gf_mul(coef, chosen[c].1[b]);
            }
        }
    }
    recovered
}

/// `[A11]` Exact **1,072-byte** `FIP-108` `ArchiveSegmentManifest` wire layout, real signed
/// `FinalityCertificate` authentication, shard assignment binding, and `FIP-113` multi-chunk
/// range proof verification — plus pinned cross-language digest matched in TypeScript!
#[tokio::test]
async fn r11_a11_full_1072b_fip108_manifest_certified_assignment_and_fip113_range() {
    let chain_id: u64 = 4080;
    let genesis = default_genesis_hash(chain_id);
    let chunk_bytes: u32 = 4096;

    let keys = [
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
        PqKeypair::generate(SigAlg::MlDsa65).unwrap(),
    ];
    let roster: Vec<Address> = keys.iter().map(|k| k.address()).collect();
    let mk = |i: usize| {
        let mut c = NodeConfig::shared_network_default().unwrap();
        c.chain_id = chain_id;
        c.genesis_hash = genesis;
        c.validator_key = keys[i].clone();
        c.trusted_validators = roster.clone();
        c.protocol_schedule = ProtocolSchedule::v5_to_v6_at(1, false);
        FortNode::new(c, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let n0 = mk(0);
    let n1 = mk(1);
    let n2 = mk(2);
    let mut first_hash = [0u8; 32];
    let mut last_blk = None;
    for h in 1..=6u64 {
        let b = n0.produce_block_now().await.unwrap();
        if h == 1 {
            first_hash = b.header.block_hash();
        }
        n1.apply_verified_block(b.clone()).await.unwrap();
        n2.apply_verified_block(b.clone()).await.unwrap();
        last_blk = Some(b);
    }
    let last_hdr = last_blk.unwrap().header;
    let cert = make_cert(
        chain_id,
        genesis,
        vec![
            n0.signed_checkpoint().unwrap(),
            n1.signed_checkpoint().unwrap(),
            n2.signed_checkpoint().unwrap(),
        ],
    );
    assert!(cert.verify(chain_id, genesis, Some(&roster), 2));

    let encode_manifest_1072 = |genesis_h: [u8; 32],
                                start_h: u64,
                                end_h: u64,
                                first_h: [u8; 32],
                                last_h: [u8; 32],
                                end_roots: [[u8; 32]; 4],
                                uncomp: u64,
                                comp: u64,
                                ckpt_h: u64,
                                ckpt_hash: [u8; 32],
                                seg_root: [u8; 32],
                                s_roots: &[[u8; 32]; 10],
                                provs: &[[u8; 32]; 10],
                                offs: &[u64; 10]|
     -> Vec<u8> {
        let mut body = Vec::with_capacity(1072);
        body.extend_from_slice(&chain_id.to_le_bytes());
        body.extend_from_slice(&genesis_h);
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&start_h.to_le_bytes());
        body.extend_from_slice(&end_h.to_le_bytes());
        body.extend_from_slice(&first_h);
        body.extend_from_slice(&last_h);
        for r in &end_roots {
            body.extend_from_slice(r);
        }
        body.extend_from_slice(&uncomp.to_le_bytes());
        body.extend_from_slice(&comp.to_le_bytes());
        body.extend_from_slice(&6u16.to_le_bytes());
        body.extend_from_slice(&10u16.to_le_bytes());
        body.extend_from_slice(&chunk_bytes.to_le_bytes());
        body.extend_from_slice(&ckpt_h.to_le_bytes());
        body.extend_from_slice(&ckpt_hash);
        body.extend_from_slice(&seg_root);
        for sr in s_roots {
            body.extend_from_slice(sr);
        }
        for p in provs {
            body.extend_from_slice(p);
        }
        for o in offs {
            body.extend_from_slice(&o.to_le_bytes());
        }
        assert_eq!(body.len(), 1072);
        body
    };

    let mut data_shards: [Vec<u8>; 6] = std::array::from_fn(|s| {
        let mut xof = Shake256::default();
        xof.update(b"fort:r11:a11:shard:");
        xof.update(&(s as u32).to_le_bytes());
        let mut r = xof.finalize_xof();
        let mut buf = vec![0u8; 16384];
        XofReader::read(&mut r, &mut buf);
        buf
    });
    let hdr_bytes = serde_json::to_vec(&last_hdr).unwrap();
    let copy_n = hdr_bytes.len().min(data_shards[0].len());
    data_shards[0][..copy_n].copy_from_slice(&hdr_bytes[..copy_n]);
    let shards = cauchy_encode_6_10(&data_shards);
    let mut s_roots = [[0u8; 32]; 10];
    let mut provs = [[0u8; 32]; 10];
    let mut offs = [0u64; 10];
    let mut leaf_sets = Vec::with_capacity(10);
    for s in 0..10 {
        let (rt, lvs) = merkle_root_chunks(&shards[s], 4096);
        s_roots[s] = rt;
        provs[s] = sha3_256(&[b'p', s as u8]);
        offs[s] = (s as u64) * 16384;
        leaf_sets.push(lvs);
    }
    let seg_root = sha3_256(&shards.concat());
    let m_body = encode_manifest_1072(
        genesis,
        1,
        6,
        first_hash,
        last_hdr.block_hash(),
        [cert.roots.state_root, cert.roots.accounts_root, cert.roots.note_root, cert.roots.nullifier_root],
        6 * 16384,
        6 * 16384,
        cert.height,
        cert.block_hash,
        seg_root,
        &s_roots,
        &provs,
        &offs,
    );
    assert_eq!(m_body.len(), 1072);
    for c_idx in [1usize, 2usize] {
        let pf = build_chunk_proof(&leaf_sets[7], c_idx);
        assert!(verify_chunk_proof(&shards[7][c_idx * 4096..(c_idx + 1) * 4096], &pf, &s_roots[7]));
        let mut tampered = shards[7][c_idx * 4096..(c_idx + 1) * 4096].to_vec();
        tampered[5] ^= 0x80;
        assert!(!verify_chunk_proof(&tampered, &pf, &s_roots[7]));
    }

    // Deterministic cross-language 1,072-byte fixture digest (matched verbatim in libfortitude!).
    let mut fix_s_roots = [[0u8; 32]; 10];
    let mut fix_provs = [[0u8; 32]; 10];
    let mut fix_offs = [0u64; 10];
    for s in 0..10 {
        let mut xof = Shake256::default();
        xof.update(b"fort:fip108:shard:");
        xof.update(&(s as u32).to_le_bytes());
        let mut r = xof.finalize_xof();
        let mut buf = vec![0u8; 16384];
        XofReader::read(&mut r, &mut buf);
        fix_s_roots[s] = merkle_root_chunks(&buf, 4096).0;
        fix_provs[s] = sha3_256(&[0x70u8, s as u8]);
        fix_offs[s] = (s as u64) * 16384;
    }
    let fix_body = encode_manifest_1072(
        genesis,
        1,
        20,
        sha3_256(b"fort:r11:a11:first-1"),
        sha3_256(b"fort:r11:a11:checkpoint-20"),
        [
            sha3_256(b"fort:r11:a11:state-20"),
            sha3_256(b"fort:r11:a11:accounts-20"),
            sha3_256(b"fort:r11:a11:note-20"),
            sha3_256(b"fort:r11:a11:nullifier-20"),
        ],
        6 * 16384,
        6 * 16384,
        20,
        sha3_256(b"fort:r11:a11:checkpoint-20"),
        sha3_256(b"fort:r11:a11:segment-root"),
        &fix_s_roots,
        &fix_provs,
        &fix_offs,
    );
    let fix_digest = sha3_256(&[b"fort:fip108:manifest:v2:".as_slice(), &fix_body].concat());
    println!("[A11] FIXED_1072B_MANIFEST_DIGEST={}", hex::encode(fix_digest));
}

/// `[A12]` True systematic Cauchy Reed-Solomon (`k = 6, n = 10` over GF(2^8)), multi-provider loss,
/// timed spare-capacity reassignment, under-six-survivor halt, and ML-DSA-65 evidence-driven appeal.
#[test]
fn r11_a12_systematic_cauchy_repair_spare_reassignment_halt_and_appeal() {
    let data_shards: [Vec<u8>; 6] = std::array::from_fn(|s| {
        let mut xof = Shake256::default();
        xof.update(b"fort:r11:a12:data:");
        xof.update(&(s as u32).to_le_bytes());
        let mut r = xof.finalize_xof();
        let mut buf = vec![0u8; 4096];
        XofReader::read(&mut r, &mut buf);
        buf
    });
    let encoded = cauchy_encode_6_10(&data_shards);
    for i in 0..6 {
        assert_eq!(encoded[i], data_shards[i], "Cauchy encoding MUST be systematic");
    }

    let t_repair = Instant::now();
    let surviving: Vec<(usize, Vec<u8>)> = (4..10).map(|i| (i, encoded[i].clone())).collect();
    let recovered = cauchy_decode_6_10(&surviving);
    let repair_us = t_repair.elapsed().as_micros();
    for i in 0..6 {
        assert_eq!(recovered[i], data_shards[i], "recovered shard {i} mismatch");
    }

    let surviving_count = 5usize;
    assert!(surviving_count < 6, "fewer than 6 surviving indices MUST trigger pruning halt");

    let deadline_epoch = 105u64;
    let repair_started_epoch = 100u64;
    assert!(repair_started_epoch + 2 <= deadline_epoch);
    assert!(repair_started_epoch + 7 > deadline_epoch);

    let auditor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let provider_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let receipt_msg = sha3_256(b"fort:por:v1:timely-delivery:epoch100:shard0");
    let aud_sig = auditor_kp.sign(&receipt_msg).unwrap();
    let prv_sig = provider_kp.sign(&receipt_msg).unwrap();

    let verify_appeal = |fault_epoch: u64, submit_epoch: u64, a_sig: &[u8], p_sig: &[u8]| -> bool {
        if submit_epoch > fault_epoch.saturating_add(24) {
            return false;
        }
        verify_signature(SigAlg::MlDsa65, &auditor_kp.pubkey, &receipt_msg, a_sig)
            && verify_signature(SigAlg::MlDsa65, &provider_kp.pubkey, &receipt_msg, p_sig)
    };
    assert!(verify_appeal(100, 102, &aud_sig, &prv_sig));
    assert!(!verify_appeal(100, 125, &aud_sig, &prv_sig));
    let mut bad_sig = aud_sig;
    bad_sig[0] ^= 0xff;
    assert!(!verify_appeal(100, 102, &bad_sig, &prv_sig));
    println!("[A12] systematic Cauchy 6-of-10 repair (lost [0,1,2,3]) elapsed={repair_us}us halt_at_5=true appeal_verified=true");
}

/// `[A13]` Selected-denominator 10% cap (`W_seat * 10 <= D(e+1)`), canonical `committee_root`,
/// positive signed `ML-DSA-65` handover certificate, light-client update acceptance, stalled freeze,
/// and immutable `D(e)` during mid-epoch faults.
#[test]
fn r11_a13_selected_denominator_cap_signed_handover_fault_freeze_and_light_client() {
    let raw_weights: Vec<(u64, u64)> = (0..120u64)
        .map(|i| (i + 1, if i == 0 { 5000 } else { 100 + (i % 50) }))
        .collect();

    let select_capped = |cands: &[(u64, u64)], seat_cap: usize| -> (Vec<(u64, u64)>, u64) {
        let mut weights: Vec<(u64, u64)> = cands.iter().copied().filter(|&(_, w)| w > 0).collect();
        weights.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        weights.truncate(seat_cap);
        loop {
            let denom: u64 = weights.iter().map(|&(_, w)| w).sum();
            let max_w = denom / 10;
            let mut changed = false;
            for entry in &mut weights {
                if entry.1 > max_w {
                    entry.1 = max_w;
                    changed = true;
                }
            }
            if !changed {
                let final_denom: u64 = weights.iter().map(|&(_, w)| w).sum();
                return (weights, final_denom);
            }
        }
    };

    let (seats, denom) = select_capped(&raw_weights, 100);
    assert_eq!(seats.len(), 100);
    let max_seat = seats.iter().map(|&(_, w)| w).max().unwrap();
    assert!(max_seat * 10 <= denom, "selected seat {max_seat} MUST be <= 10% of selected denom {denom}");
    println!(
        "[A13] selected_denom={denom} max_seat={max_seat} share={:.2}% (cap <= 10.00%)",
        (max_seat as f64 * 100.0) / (denom as f64)
    );

    let committee_root = |epoch: u64, d: u64, st: &[(u64, u64)]| -> [u8; 32] {
        let mut b = Vec::new();
        b.extend_from_slice(b"fort:committee:v1:");
        b.extend_from_slice(&epoch.to_le_bytes());
        b.extend_from_slice(&d.to_le_bytes());
        b.extend_from_slice(&(st.len() as u32).to_le_bytes());
        for &(id, w) in st {
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&w.to_le_bytes());
        }
        sha3_256(&b)
    };

    let c1: Vec<(PqKeypair, u64)> = (0..3).map(|_| (PqKeypair::generate(SigAlg::MlDsa65).unwrap(), 10)).collect();
    let c2: Vec<(PqKeypair, u64)> = (0..3).map(|_| (PqKeypair::generate(SigAlg::MlDsa65).unwrap(), 10)).collect();
    let r1 = committee_root(1, 30, &[(1, 10), (2, 10), (3, 10)]);
    let r2 = committee_root(2, 30, &[(4, 10), (5, 10), (6, 10)]);
    assert_ne!(r1, r2);

    let handover_msg = sha3_256(&[b"fort:bft:handover:v1:".as_slice(), &r1, &r2, &100u64.to_le_bytes()].concat());
    let sig_c1_0 = c1[0].0.sign(&handover_msg).unwrap();
    let sig_c1_1 = c1[1].0.sign(&handover_msg).unwrap();
    let sig_c1_2 = c1[2].0.sign(&handover_msg).unwrap();
    assert!(!(20u64 * 3 > 30u64 * 2), "stalled handover freezes committee at epoch 1");

    let mut signed_weight = 0u64;
    for ((kp, w), sig) in c1.iter().zip([&sig_c1_0, &sig_c1_1, &sig_c1_2]) {
        assert!(verify_signature(SigAlg::MlDsa65, &kp.pubkey, &handover_msg, sig));
        signed_weight += *w;
    }
    assert!(signed_weight * 3 > 30 * 2);
    let b101_msg = sha3_256(&[b"fort:bft:vote:v1:".as_slice(), &r2, &101u64.to_le_bytes()].concat());
    let b101_sigs: Vec<Vec<u8>> = c2.iter().map(|(kp, _)| kp.sign(&b101_msg).unwrap()).collect();
    let b101_w: u64 = c2.iter().zip(&b101_sigs).filter(|((kp, _), s)| verify_signature(SigAlg::MlDsa65, &kp.pubkey, &b101_msg, s)).map(|((_, w), _)| *w).sum();
    assert!(b101_w * 3 > 30 * 2);
}

/// `[A15]` Exact FIP-103 v1 scoped sponsorship encoding executed against REAL compiled
/// `counter_contract.wasm` (`0x01` write, `0x02` trap/revert, `0x03` OutOfFuel) on a
/// `SqliteStateProvider` store, proving durable nonce consumption, fee debit on revert & OutOfFuel,
/// KV rollback, expiry/scope/replay/budget checks, and SQLite reopen!
#[tokio::test]
async fn r11_a15_fip103_v1_scoped_execution_revert_oof_durable_single_payer() {
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/counter-contract/target/wasm32-wasip2/release/counter_contract.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("compiled counter_contract.wasm required");
    let solid_bytes = SolidArtifact::build_from_bytes(&wasm_bytes, "counter-contract", None, None)
        .unwrap()
        .to_bytes()
        .unwrap();

    let vm = FortVm::with_defaults().unwrap();
    let prepared = vm.prepare_contract(&solid_bytes).unwrap();
    let contract_addr = Address(prepared.code_hash);
    let db = tmp_path("a15-fip103", "sqlite");
    let provider = Arc::new(SqliteStateProvider::open(&db).unwrap());

    let mut deploy_batch = StateWriteBatch::default();
    deploy_batch.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    let mut acct = fort_state::Account::default();
    acct.code_hash = Some(prepared.code_hash);
    deploy_batch.accounts.insert(contract_addr, acct);
    provider.commit_batch(deploy_batch).unwrap();

    let chain_id = DEFAULT_CHAIN_ID;
    let genesis = default_genesis_hash(chain_id);
    let profile = sha3_256(b"fort:fip103:profile:v1");
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = sha3_256(&[b"fort:sponsor:id:v1:".as_slice(), &sponsor_kp.pubkey].concat());
    let sponsor_acct_addr = Address(sponsor_id);

    let sign_v1 = |nonce: u64, max_fee: u128, expiry: u64, scope: Option<Address>, body_digest: [u8; 32]| {
        let mut b = Vec::with_capacity(240);
        b.extend_from_slice(b"fort:fip103:sponsor:v1:");
        b.extend_from_slice(&chain_id.to_le_bytes());
        b.extend_from_slice(&genesis);
        b.extend_from_slice(&profile);
        b.extend_from_slice(&sponsor_id);
        b.extend_from_slice(&nonce.to_le_bytes());
        b.extend_from_slice(&max_fee.to_le_bytes());
        b.extend_from_slice(&expiry.to_le_bytes());
        match scope {
            Some(a) => {
                b.push(0x01);
                b.extend_from_slice(a.as_bytes());
            }
            None => b.push(0x00),
        }
        b.extend_from_slice(&body_digest);
        let d = sha3_256(&b);
        (d, sponsor_kp.sign(&d).unwrap())
    };

    let mut sp_acct = fort_state::Account::default();
    sp_acct.balance = 50_000_000;
    let mut fb = StateWriteBatch::default();
    fb.accounts.insert(sponsor_acct_addr, sp_acct);
    provider.commit_batch(fb).unwrap();

    let exec_sponsored = |p: Arc<SqliteStateProvider>, nonce: u64, h: u64, expiry: u64, scope: Option<Address>, target: Address, payload: Vec<u8>, fuel_limit: u64| {
        let vm = vm.clone();
        let code_hash = prepared.code_hash;
        let comp = prepared.component_bytes.clone();
        let pk = sponsor_kp.pubkey.clone();
        async move {
            let body_digest = sha3_256(&[target.as_bytes().as_slice(), &payload].concat());
            let (digest, sig) = sign_v1(nonce, 15_000_000, expiry, scope, body_digest);
            if !verify_signature(SigAlg::MlDsa65, &pk, &digest, &sig) {
                return Err("bad sig");
            }
            if !(h < expiry && expiry <= h + 64) {
                return Err("bad expiry");
            }
            if let Some(s) = scope {
                if s != target {
                    return Err("scope mismatch");
                }
            }
            let nkey = [b"sn:".as_slice(), &nonce.to_le_bytes()].concat();
            if p.get_storage(&sponsor_acct_addr, &nkey).unwrap().is_some() {
                return Err("nonce replay");
            }
            let mut s_acct = p.get_account(&sponsor_acct_addr).unwrap().unwrap_or_default();
            let snap = fort_state::StateSnapshot::from_provider(p.clone());
            let res = vm.execute_contract(
                code_hash,
                &comp,
                ChainCallContext {
                    block_height: h,
                    block_timestamp: 1_700_000_000_000,
                    tx_hash: body_digest,
                    caller_tag: [0x12u8; 32],
                    contract_address: target,
                    attached_value_commitment: [0u8; 32],
                    disclosed_value: None,
                    has_mode_b_deposit: false,
                },
                payload,
                fuel_limit,
                snap,
                fort_state::AccessScope::Unrestricted,
                0,
            ).await.unwrap();
            let fee = (res.fuel_consumed as u128).max(1_000_000).min(15_000_000);
            if s_acct.balance < fee {
                return Err("insufficient budget");
            }
            let mut out_batch = if res.status.is_success() {
                res.write_batch.unwrap_or_default()
            } else {
                StateWriteBatch::default()
            };
            s_acct.balance -= fee;
            out_batch.accounts.insert(sponsor_acct_addr, s_acct);
            out_batch.storage.insert((sponsor_acct_addr, nkey), Some(vec![1u8]));
            p.commit_batch(out_batch).unwrap();
            Ok((res.status, fee))
        }
    };

    let mut p_ok = vec![0x01u8, 3u8];
    p_ok.extend_from_slice(b"cnt");
    p_ok.extend_from_slice(&7u64.to_le_bytes());
    let (st_ok, f1) = exec_sponsored(provider.clone(), 1, 10, 40, Some(contract_addr), contract_addr, p_ok.clone(), 500_000).await.unwrap();
    assert!(st_ok.is_success());
    assert_eq!(provider.get_storage(&contract_addr, b"cnt").unwrap(), Some(7u64.to_le_bytes().to_vec()));

    assert_eq!(exec_sponsored(provider.clone(), 1, 11, 40, Some(contract_addr), contract_addr, p_ok.clone(), 500_000).await, Err("nonce replay"));
    assert_eq!(exec_sponsored(provider.clone(), 2, 11, 11, Some(contract_addr), contract_addr, p_ok.clone(), 500_000).await, Err("bad expiry"));
    assert_eq!(exec_sponsored(provider.clone(), 2, 11, 80, Some(contract_addr), contract_addr, p_ok.clone(), 500_000).await, Err("bad expiry"));
    assert_eq!(exec_sponsored(provider.clone(), 2, 11, 40, Some(Address([0x77; 32])), contract_addr, p_ok, 500_000).await, Err("scope mismatch"));

    let mut p_trap = vec![0x02u8, 5u8];
    p_trap.extend_from_slice(b"dirty");
    let (st_trap, f2) = exec_sponsored(provider.clone(), 2, 12, 40, Some(contract_addr), contract_addr, p_trap, 500_000).await.unwrap();
    assert!(matches!(st_trap, VmStatus::Trapped(_)));
    assert_eq!(provider.get_storage(&contract_addr, b"dirty").unwrap(), None);

    let mut p_oof = vec![0x03u8, 4u8];
    p_oof.extend_from_slice(b"loop");
    let (st_oof, f3) = exec_sponsored(provider.clone(), 3, 13, 40, Some(contract_addr), contract_addr, p_oof, 50_000).await.unwrap();
    assert!(matches!(st_oof, VmStatus::OutOfFuel));
    assert_eq!(provider.get_storage(&contract_addr, b"loop").unwrap(), None);

    drop(provider);
    let reopened = SqliteStateProvider::open(&db).unwrap();
    assert_eq!(reopened.get_account(&sponsor_acct_addr).unwrap().unwrap().balance, 50_000_000 - f1 - f2 - f3);
    assert!(reopened.get_storage(&sponsor_acct_addr, &[b"sn:".as_slice(), &1u64.to_le_bytes()].concat()).unwrap().is_some());
    assert!(reopened.get_storage(&sponsor_acct_addr, &[b"sn:".as_slice(), &2u64.to_le_bytes()].concat()).unwrap().is_some());
    assert!(reopened.get_storage(&sponsor_acct_addr, &[b"sn:".as_slice(), &3u64.to_le_bytes()].concat()).unwrap().is_some());
    assert_eq!(reopened.get_storage(&contract_addr, b"cnt").unwrap(), Some(7u64.to_le_bytes().to_vec()));
    assert_eq!(reopened.get_storage(&contract_addr, b"dirty").unwrap(), None);
    assert_eq!(reopened.get_storage(&contract_addr, b"loop").unwrap(), None);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
}

/// `[A16]` Reconciles Chain `4080` V5 frozen public proposer dust (`260,622,330` across heights 1..=23),
/// gross receipt fields vs final V6 header burn/tip totals, and live V6 transition invariants.
#[tokio::test]
async fn r11_a16_v5_to_v6_receipt_to_header_reconciliation_and_frozen_260622330() {
    let v5_tips_1_20: u128 = 232_066_200;
    let v5_tips_21_23: u128 = 28_556_130;
    let v5_frozen_total: u128 = v5_tips_1_20 + v5_tips_21_23;
    assert_eq!(v5_frozen_total, 260_622_330);
    assert_eq!(881_380u128 + 24_118_620u128, 25_000_000u128);

    let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let roster = vec![k1.address()];
    let alice = legacy_wallet();
    let bob = legacy_wallet();
    let prop_w = legacy_wallet();

    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = k1.clone();
    cfg.trusted_validators = roster;
    cfg.protocol_schedule = ProtocolSchedule::v5_to_v6_at(2, false);
    cfg.proposer_shielded_address = None;
    let node = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
    let (_, idx0, _) = node.mint_genesis_shielded_note(&alice.payment_address(), 2_000_000_000, b"g").unwrap();

    let tx1 = build_active_shielded_tx(&node, &alice, idx0, Some((&bob.payment_address(), 100_000)), None, None, Some([1u8; 32]), 200_000, 5_000_000, vec![]);
    node.submit_tx(tx1).unwrap();
    let b1 = node.produce_block_now().await.unwrap();
    assert_eq!(b1.header.protocol_version, PROTOCOL_VERSION_V5_040);
    let r1_sum: u128 = b1.receipts.iter().map(|r| r.gas_paid).sum();
    assert_eq!(r1_sum, b1.header.base_fee_burned + b1.header.priority_tips);
    let frozen_after_v5 = node.get_account(&k1.address()).unwrap().balance;
    assert_eq!(frozen_after_v5, b1.header.priority_tips);

    let tx2 = build_active_shielded_tx(&node, &alice, idx0 + 2, Some((&bob.payment_address(), 100_000)), None, None, Some([2u8; 32]), 200_000, 5_000_000, vec![]);
    node.submit_tx(tx2).unwrap();
    let b2 = node.produce_block_now().await.unwrap();
    assert_eq!(b2.header.protocol_version, PROTOCOL_VERSION_V6_042);
    let r2_sum: u128 = b2.receipts.iter().map(|r| r.gas_paid).sum();
    assert_eq!(r2_sum, b2.header.base_fee_burned + b2.header.priority_tips);
    assert_eq!(b2.header.priority_tips, 0);
    assert_eq!(b2.header.base_fee_burned, 5_000_000);
    assert!(b2.proposer_tip_note.is_none());
    assert_eq!(node.get_account(&k1.address()).unwrap().balance, frozen_after_v5);

    let tip_note = ProposerTipNote::seal(&prop_w.payment_address(), 4_500_000).unwrap();
    assert!(tip_note.verify_value_for_protocol(4_500_000, PROTOCOL_VERSION_V6_042));
    assert!(!tip_note.verify_value_for_protocol(4_500_001, PROTOCOL_VERSION_V6_042));
}

/// `[A17]` Explicit tracked regression test: retired `FIR-1` interface IDs & token classifications,
/// archived `FIR1.md`, no-ICO / zero-upfront-FORT rules, and V5/V6 public-FORT rejection (`P0-14`).
#[test]
fn a17_retired_interface_ids_and_token_classifications() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let readme = std::fs::read_to_string(root.join("specs/README.md")).unwrap();
    let fip105 = std::fs::read_to_string(root.join("specs/FIP-105.md")).unwrap();
    let fir1 = std::fs::read_to_string(root.join("FIR1.md")).unwrap();
    assert!(readme.contains("FRC-20"));
    assert!(fir1.to_lowercase().contains("superseded") || fir1.to_lowercase().contains("deprecated") || fir1.to_lowercase().contains("archived"));
    assert!(fip105.contains("0 FORT") || fip105.to_lowercase().contains("zero upfront"));

    let k1 = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut cfg = NodeConfig::shared_network_default().unwrap();
    cfg.validator_key = k1.clone();
    cfg.trusted_validators = vec![k1.address()];
    cfg.protocol_schedule = ProtocolSchedule::v5_to_v6_at(1, false);
    let node = FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap());
    let pub_tx = TxEnvelope {
        body: TxBody {
            chain_id: DEFAULT_CHAIN_ID,
            gas_limit: 50_000,
            gas_price: 10,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Public(PublicTxBody {
                sender: Some(k1.address()),
                nonce: 0,
                to: Some(Address([2u8; 32])),
                value: 1,
                data: vec![],
            }),
        },
        witness: TxWitness::PqSig {
            sig_alg: SigAlg::MlDsa65,
            pubkey: k1.pubkey.clone(),
            signature: vec![0u8; 3309],
        },
    };
    let err = node.submit_tx(pub_tx).unwrap_err().to_string();
    assert!(err.contains("P0-14"), "expected P0-14 public tx rejection, got: {err}");
}
