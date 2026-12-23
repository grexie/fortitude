#![allow(unused_imports)]

use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, verify_signature, Address, EncryptedNote,
    PqKeypair, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    bootstrap_from_quorum, default_genesis_hash, octary_hash8, start_sync_server,
    verify_certified_archive_range_fresh, ArchiveChunkProof, CertifiedArchiveRangeResponse,
    FeeSponsorAuth, FinalityCertificate, FortNode, NodeConfig, PostAuditOutcome, PostAuditPipeline,
    PostVerifyJob, ProtocolParams, ProtocolSchedule, ShieldedTxBody, TxBody, TxEnvelope, TxKind,
    TxWitness, DEFAULT_CHAIN_ID, DEFAULT_MAX_QUEUE_BYTES, DEFAULT_MAX_QUEUE_ITEMS,
    FIP107_BODY_BYTES, FIP107_OPENING_BYTES, FIP107_RESPONSE_BYTES,
};
use fort_state::{
    smt_key_hash, Account, MemoryStateProvider,
    SparseMerkleTrie, SponsorBudget, SqliteStateProvider, StateProvider, StateWriteBatch,
};
use fort_vm::FortVm;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use solid_pkg::SolidArtifact;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

fn tmp_path(tag: &str, ext: &str) -> PathBuf {
    let r = random_bytes::<6>().unwrap();
    std::env::temp_dir().join(format!("fort-v045-r10-{tag}-{}.{ext}", hex::encode(r)))
}

fn cleanup_sqlite(db: &PathBuf) {
    let _ = std::fs::remove_file(db);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db.display()));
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
            if idx + 1 < level.len() { level[idx + 1] } else { level[idx] }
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
#[tokio::test]
async fn archive_interop_and_replay() {
    let keys: Vec<_> = (0..3).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();
    let mk_node = |idx: usize| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let leader = mk_node(0);
    let r1 = mk_node(1);
    let r2 = mk_node(2);

    // Produce REAL blocks 1..=5 and finalize cert_seg(5)
    let observer = mk_node(1);
    let mut blocks_1_5 = Vec::new();
    for _ in 1..=5 {
        let blk = leader.produce_block_now().await.unwrap();
        r1.apply_verified_block(blk.clone()).await.unwrap();
        r2.apply_verified_block(blk.clone()).await.unwrap();
        observer.apply_verified_block(blk.clone()).await.unwrap();
        blocks_1_5.push(blk);
    }
    let seg_ckpt_h = 5u64;
    let seg_ckpt_hash = blocks_1_5[4].header.block_hash();
    let seg_roots = leader.state_roots().unwrap();

    // Encode real blocks 1..=5 bytes into 6-of-10 Cauchy shards
    assert_eq!(observer.state_roots().unwrap(), seg_roots);
    let seg_raw = serde_json::to_vec(&blocks_1_5).unwrap();
    let pad_len = ((seg_raw.len() + 6 * 4096 - 1) / (6 * 4096)) * 4096;
    let data: [Vec<u8>; 6] = std::array::from_fn(|i| {
        let start = i * pad_len;
        let mut v = vec![0u8; pad_len];
        if start < seg_raw.len() {
            let end = (start + pad_len).min(seg_raw.len());
            v[..end - start].copy_from_slice(&seg_raw[start..end]);
        }
        v
    });
    let encoded = cauchy_encode_6_10(&data);
    let chunk_bytes = 4096usize;
    let mut shard_roots = [[0u8; 32]; 10];
    let mut providers = [[0u8; 32]; 10];
    let mut offsets = [0u64; 10];
    for s in 0..10 {
        shard_roots[s] = merkle_root_chunks(&encoded[s], chunk_bytes).0;
        providers[s] = sha3_256(&[0x91, s as u8]);
        offsets[s] = (s as u64) * (pad_len as u64);
    }

    let chain_id = leader.chain_id();
    let genesis = leader.genesis_hash();
    let mk_manifest = |end_h: u64, ckpt_h: u64| {
        let mut b = Vec::with_capacity(1072);
        b.extend_from_slice(&chain_id.to_le_bytes());
        b.extend_from_slice(&genesis);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&end_h.to_le_bytes());
        b.extend_from_slice(&blocks_1_5[0].header.block_hash());
        b.extend_from_slice(&seg_ckpt_hash);
        b.extend_from_slice(&seg_roots.state_root);
        b.extend_from_slice(&seg_roots.accounts_root);
        b.extend_from_slice(&seg_roots.note_root);
        b.extend_from_slice(&seg_roots.nullifier_root);
        b.extend_from_slice(&(seg_raw.len() as u64).to_le_bytes());
        b.extend_from_slice(&((6 * pad_len) as u64).to_le_bytes());
        b.extend_from_slice(&6u16.to_le_bytes());
        b.extend_from_slice(&10u16.to_le_bytes());
        b.extend_from_slice(&(chunk_bytes as u32).to_le_bytes());
        b.extend_from_slice(&ckpt_h.to_le_bytes());
        b.extend_from_slice(&seg_ckpt_hash);
        b.extend_from_slice(&sha3_256(&seg_raw));
        for r in &shard_roots { b.extend_from_slice(r); }
        for p in &providers { b.extend_from_slice(p); }
        for o in &offsets { b.extend_from_slice(&o.to_le_bytes()); }
        assert_eq!(b.len(), 1072);
        b
    };

    let manifest_body = mk_manifest(5, seg_ckpt_h);
    let mut m_in = b"fort:fip108:manifest:v2:".to_vec();
    m_in.extend_from_slice(&manifest_body);
    let manifest_digest = sha3_256(&m_in);

    // Register manifest_digest in registry contract storage inside REAL block 6 (h_reg = 6 > h_end = 5)!
    let reg_addr = Address(sha3_256(b"fort:fip108:registry:live-test"));
    let reg_key = b"seg:1-5".to_vec();
    let mut reg_batch = StateWriteBatch::default();
    let mut reg_acct = Account::default();
    reg_acct.code_hash = Some(sha3_256(b"registry-code"));
    reg_batch.accounts.insert(reg_addr, reg_acct.clone());
    reg_batch.storage.insert((reg_addr, reg_key.clone()), Some(manifest_digest.to_vec()));
    for n in [&leader, &r1, &r2] {
        n.provider().commit_batch(reg_batch.clone()).unwrap();
    }
    let blk6 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk6.header.height, 6);
    r1.apply_verified_block(blk6.clone()).await.unwrap();
    r2.apply_verified_block(blk6.clone()).await.unwrap();
    let votes6 = vec![leader.signed_checkpoint().unwrap(), r1.signed_checkpoint().unwrap(), r2.signed_checkpoint().unwrap()];
    let cert_reg6 = FinalityCertificate {
        chain_id, genesis_hash: genesis, height: 6, block_hash: votes6[0].block_hash,
        roots: votes6[0].roots, manifest_hash: votes6[0].manifest_hash, attestations: votes6,
    };

    // Build genuine 2-level SMT proofs from committed state at height 6
    let mut storage_trie = SparseMerkleTrie::new();
    storage_trie.insert_kv(&reg_key, &manifest_digest);
    let storage_proof = storage_trie.prove_kv(&reg_key).unwrap();
    reg_acct.storage_root = storage_trie.root();
    let mut acct_trie = SparseMerkleTrie::new();
    acct_trie.insert_hashed(smt_key_hash(reg_addr.as_bytes()), reg_acct.commitment());
    assert_eq!(acct_trie.root(), cert_reg6.roots.accounts_root);
    let account_proof = acct_trie.prove_hashed(&smt_key_hash(reg_addr.as_bytes())).unwrap();

    let (sh7_root, sh7_leaves) = merkle_root_chunks(&encoded[7], chunk_bytes);
    assert_eq!(sh7_root, shard_roots[7]);
    let range_off = 0usize;
    let range_len = 2500usize;
    let resp = CertifiedArchiveRangeResponse {
        manifest_body: manifest_body.clone(),
        registry_address: reg_addr,
        registry_account: reg_acct.clone(),
        manifest_storage_key: reg_key,
        storage_proof,
        account_proof,
        provider: providers[7],
        shard_index: 7,
        sector_offset: offsets[7],
        range_offset: range_off as u64,
        range_length: range_len as u64,
        requested_bytes: encoded[7][range_off..range_off + range_len].to_vec(),
        chunks: vec![ArchiveChunkProof {
            chunk_index: 0,
            chunk_bytes: encoded[7][..chunk_bytes].to_vec(),
            steps: build_chunk_proof(&sh7_leaves, 0),
        }],
    };


    assert_eq!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &resp), Ok(manifest_digest));
    let ch = &resp.chunks[0];
    let sample=serde_json::json!({
        "roster": roster, "chain":chain_id,"genesis":genesis,"cert":cert_reg6,
        "body":resp.manifest_body,"registry":resp.registry_address.0,"account":resp.registry_account,
        "key":resp.manifest_storage_key,"storage":resp.storage_proof,"acctProof":resp.account_proof,
        "provider":resp.provider,"idx":resp.shard_index,"offset":resp.sector_offset,
        "start":resp.range_offset,"size":resp.range_length,"data":resp.requested_bytes,
        "chunk":[ch.chunk_index,ch.chunk_bytes,ch.steps],"digest":manifest_digest
    });
    let out=PathBuf::from(std::env::var("AUDIT").unwrap()).join("vectors");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("archive.json"),serde_json::to_vec(&sample).unwrap()).unwrap();
    println!("A11 same roots after blocks 1-5. Rust verified {} bytes. Block 6 transaction count = {}",resp.range_length,blk6.txs.len());
    let applied=observer.apply_verified_block(blk6).await;
    println!("A11 peer replay with only block data = {:?}. Roots agree = {}",applied,observer.state_roots().unwrap()==cert_reg6.roots);
    assert!(applied.is_ok() && observer.state_roots().unwrap()==cert_reg6.roots,"new peer should reproduce the registered checkpoint by replay");
}
#[test]
fn committee_interop() {
    let kps: Vec<_> = (0..16).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();

    let encode_and_root = |epoch: u64, seats: &[( [u8; 32], u64 )]| -> (Vec<u8>, u64, [u8; 32]) {
        let denom: u64 = seats.iter().map(|&(_, w)| w).sum();
        let mut body = Vec::with_capacity(20 + seats.len() * 40);
        body.extend_from_slice(&epoch.to_le_bytes());
        body.extend_from_slice(&denom.to_le_bytes());
        body.extend_from_slice(&(seats.len() as u32).to_le_bytes());
        for &(prov, w) in seats {
            body.extend_from_slice(&prov);
            body.extend_from_slice(&w.to_le_bytes());
        }
        let mut pre = b"fort:committee:v1:".to_vec();
        pre.extend_from_slice(&body);
        (body, denom, sha3_256(&pre))
    };

    // Exact byte-for-byte parity check against TypeScript `committee.ts`!
    let raw_w = [5000u64, 4000, 1200, 1200, 1100, 1100, 1000, 1000, 900, 900, 800, 800];
    let select_capped = |epoch: u64, mut cands: Vec<([u8; 32], u64)>| -> (Vec<([u8; 32], u64)>, Vec<u8>, u64, [u8; 32]) {
        cands.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        loop {
            let d: u64 = cands.iter().map(|&(_, w)| w).sum();
            let cap = d / 10;
            let mut chg = false;
            for (_, w) in &mut cands {
                if *w > cap { *w = cap; chg = true; }
            }
            if !chg { break; }
        }
        cands.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let (body, denom, root) = encode_and_root(epoch, &cands);
        (cands, body, denom, root)
    };
    let ts_cands: Vec<_> = (0..12).map(|i| ([0xa0u8 + i as u8; 32], raw_w[i])).collect();
    let (_, ts_body, ts_denom, ts_root) = select_capped(1, ts_cands);
    assert_eq!(ts_body.len(), 500);
    assert_eq!(ts_denom, 12_500);
    assert_eq!(hex::encode(ts_root), "b1d761fdc92bd66122d6ef9842f8977363c8345624b14bfebcd0a8f5e74c1c2b");

    // Live light client test with real ML-DSA-65 keys
    let pk_by_prov: BTreeMap<[u8; 32], Vec<u8>> = kps.iter().map(|k| (k.address().0, k.pubkey.clone())).collect();
    let kp_by_prov: BTreeMap<[u8; 32], &PqKeypair> = kps.iter().map(|k| (k.address().0, k)).collect();
    let e1_cands: Vec<_> = (0..12).map(|i| (kps[i].address().0, raw_w[i])).collect();
    let (e1, e1_body, d_e1, r_e1) = select_capped(1, e1_cands.clone());
    assert_eq!(e1_body.len(), 500);

    let max_churn = |n: usize| (n / 10).max(1);
    assert_eq!(max_churn(12), 1);

    let count_added = |prev: &[([u8; 32], u64)], next: &[([u8; 32], u64)]| -> usize {
        let s: BTreeSet<[u8; 32]> = prev.iter().map(|&(p, _)| p).collect();
        next.iter().filter(|&&(p, _)| !s.contains(&p)).count()
    };
    let verify_q = |comm: &[([u8; 32], u64)], denom: u64, digest: &[u8; 32], sigs: &[([u8; 32], Vec<u8>)]| -> bool {
        let wmap: BTreeMap<[u8; 32], u64> = comm.iter().copied().collect();
        let mut seen = BTreeSet::new();
        let mut wsum = 0u64;
        for (p, sig) in sigs {
            if let Some(&w) = wmap.get(p) {
                if seen.insert(*p) && verify_signature(SigAlg::MlDsa65, &pk_by_prov[p], digest, sig) {
                    wsum += w;
                }
            }
        }
        (wsum as u128) * 3 > (denom as u128) * 2
    };

    // Reject 2-seat churn (> max(1, floor(12/10)) = 1) and < 10 seats
    let mut c_bad2 = e1_cands[..10].to_vec();
    c_bad2.push((kps[12].address().0, 850));
    c_bad2.push((kps[13].address().0, 850));
    let (e2_bad2, _, _, _) = select_capped(2, c_bad2);
    assert!(count_added(&e1, &e2_bad2) > max_churn(e1.len()));

    let (e2_small, _, _, _) = select_capped(2, e1_cands[..9].to_vec());
    assert!(e2_small.len() < 10);

    // Valid 1-seat churn (drop 11, admit 12)
    let mut c_ok = e1_cands[..11].to_vec();
    c_ok.push((kps[12].address().0, 850));
    let (e2, e2_body, d_e2, r_e2) = select_capped(2, c_ok);
    assert_eq!(e2_body.len(), 500);
    assert!(count_added(&e1, &e2) <= max_churn(e1.len()));

    let state_root = sha3_256(b"fort:v045:a13:state");
    let mut ho = b"fort:committee:handover:v1:".to_vec();
    ho.extend_from_slice(&r_e1);
    ho.extend_from_slice(&r_e2);
    ho.extend_from_slice(&d_e2.to_le_bytes());
    ho.extend_from_slice(&100u64.to_le_bytes());
    ho.extend_from_slice(&state_root);
    let ho_d = sha3_256(&ho);

    // Stalled handover (<= 2/3) freezes Epoch 1; persist across SQLite reopen!
    let sigs7: Vec<_> = e1.iter().take(7).map(|&(p, _)| (p, kp_by_prov[&p].sign(&ho_d).unwrap())).collect();
    assert!(!verify_q(&e1, d_e1, &ho_d, &sigs7));
    let db = tmp_path("a13-lc", "sqlite");
    let lc_addr = Address(sha3_256(b"fort:fip109:lc"));
    {
        let p = SqliteStateProvider::open(&db).unwrap();
        let mut b = StateWriteBatch::default();
        b.storage.insert((lc_addr, b"active_root".to_vec()), Some(r_e1.to_vec()));
        p.commit_batch(b).unwrap();
    }
    {
        let p_re = SqliteStateProvider::open(&db).unwrap();
        assert_eq!(p_re.get_storage(&lc_addr, b"active_root").unwrap(), Some(r_e1.to_vec()));
        // > 2/3 promotes Epoch 2!
        let sigs9: Vec<_> = e1.iter().take(9).map(|&(p, _)| (p, kp_by_prov[&p].sign(&ho_d).unwrap())).collect();
        assert!(verify_q(&e1, d_e1, &ho_d, &sigs9));
        let mut b = StateWriteBatch::default();
        b.storage.insert((lc_addr, b"active_root".to_vec()), Some(r_e2.to_vec()));
        p_re.commit_batch(b).unwrap();
    }
    cleanup_sqlite(&db);

    // Verify subsequent distinct checkpoint under Epoch 2 with immutable D(e2)
    let ckpt2 = sha3_256(b"fort:v045:a13:ckpt-101");
    let rem10: Vec<_> = e2.iter().skip(2).map(|&(p, _)| (p, kp_by_prov[&p].sign(&ckpt2).unwrap())).collect();
    assert!(verify_q(&e2, d_e2, &ckpt2, &rem10));
    let rem7: Vec<_> = e2.iter().skip(5).map(|&(p, _)| (p, kp_by_prov[&p].sign(&ckpt2).unwrap())).collect();
    assert!(!verify_q(&e2, d_e2, &ckpt2, &rem7));

    let pks:Vec<_> = pk_by_prov.iter().collect();
    let sigs9: Vec<_> = e1.iter().take(9).map(|&(p, _)| (p, kp_by_prov[&p].sign(&ho_d).unwrap())).collect();
    let sample=serde_json::json!({"pks":pks,"e1":e1_body,"e2":e2_body,"state":state_root,
      "h":100,"stalled":sigs7,"handover":sigs9,"laterDigest":ckpt2,"later":rem10,"short":rem7});
    let out=PathBuf::from(std::env::var("AUDIT").unwrap()).join("vectors");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("committee.json"),serde_json::to_vec(&sample).unwrap()).unwrap();
}
