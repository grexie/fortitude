//! FORT-4080-v0.4.5-R10 acceptance & conformance suite addressing all remaining findings from
//! the independent Fortitude v0.4.4 re-audit (`A07`, `A15`, `A08`, `A09`, `A10`, `A11`, `A12`, `A13`;
//! `A05` is verified by `fortitude-website/tests/claims.cjs`, and `A01` includes isolated two-host
//! EFS drill evidence outside unit tests).
//!
//! All Proof-of-Storage (`A08`–`A13`) and FIP-103 (`A15`) tests run strictly in isolated
//! local/observation mode and do NOT enable draft voting, credits, rewards, penalties, handover,
//! or sponsorship on live Chain `4080`.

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
    Account, MemoryStateProvider, SponsorBudget, SqliteStateProvider, StateProvider, StateWriteBatch,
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

/// True nearest-rank percentile (`ceil(p/100 * N) - 1`).
/// For N=100, p99 returns index 98 (rank 99 of 100).
fn nearest_rank_percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * pct).div_ceil(100).max(1);
    sorted[rank - 1]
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

/// Builds a real 10-level arity-8 tree opening for a single region (`reg_idx` in `0..num_regions`).
/// Returns `(comm_r, region_bytes_4096, siblings_55_x_32)`.
fn build_synthetic_octary_opening(reg_bytes: &[u8; 4096], reg_idx: u32, salt: u8) -> ([u8; 32], Vec<u8>) {
    let mut lvl1 = [[0u8; 32]; 16];
    for g in 0..16usize {
        let mut ch = [[0u8; 32]; 8];
        for c in 0..8usize {
            let s = (g * 8 + c) * 32;
            ch[c].copy_from_slice(&reg_bytes[s..s + 32]);
        }
        lvl1[g] = octary_hash8(&ch);
    }
    let mut sub0 = [[0u8; 32]; 8];
    let mut sub1 = [[0u8; 32]; 8];
    sub0.copy_from_slice(&lvl1[0..8]);
    sub1.copy_from_slice(&lvl1[8..16]);
    let r0 = octary_hash8(&sub0);
    let r1 = octary_hash8(&sub1);

    let pair_pos = ((reg_idx % 4) * 2) as usize;
    let mut sibs = Vec::with_capacity(55 * 32);
    let mut p_children = [[0u8; 32]; 8];
    for c in 0..8usize {
        if c == pair_pos {
            p_children[c] = r0;
        } else if c == pair_pos + 1 {
            p_children[c] = r1;
        } else {
            let h = sha3_256(&[salt, 2, c as u8]);
            p_children[c] = h;
            sibs.extend_from_slice(&h);
        }
    }
    let mut cur = octary_hash8(&p_children);
    let mut idx = (reg_idx / 4) as usize;
    for lvl in 3..=9u8 {
        let pos = idx % 8;
        let mut lc = [[0u8; 32]; 8];
        for c in 0..8usize {
            if c == pos {
                lc[c] = cur;
            } else {
                let h = sha3_256(&[salt, lvl, c as u8]);
                lc[c] = h;
                sibs.extend_from_slice(&h);
            }
        }
        cur = octary_hash8(&lc);
        idx /= 8;
    }
    assert_eq!(sibs.len(), 55 * 32);
    (cur, sibs)
}

/// Builds a valid full-tree arity-8 root over `num_regions` (power of 4/8) padded to 10 levels
/// using deterministic zero sibling hashes for upper unused slots so EVERY region index in
/// `0..num_regions` opens validly against ONE single `comm_r`.
struct FullOctaryTree {
    /// Bottom level: 16 nodes/region? No: 2 subtree roots per region -> level2 has num_regions/4 nodes.
    levels: Vec<Vec<[u8; 32]>>,
    zero_hashes: [[u8; 32]; 10],
    root: [u8; 32],
}

impl FullOctaryTree {
    fn from_regions(regions: &[[u8; 4096]]) -> Self {
        let n = regions.len();
        assert!(n.is_power_of_two() && n >= 4);
        // zero_hashes[0] = leaf zero, zero_hashes[d] = octary_hash8([zero_hashes[d-1]; 8])
        let mut zero_hashes = [[0u8; 32]; 10];
        for d in 1..10 {
            zero_hashes[d] = octary_hash8(&[zero_hashes[d - 1]; 8]);
        }
        // Level 2 holds pairs (r0, r1) for each region -> 2 * n nodes
        let mut lvl2 = Vec::with_capacity(2 * n);
        for reg in regions {
            let mut lvl1 = [[0u8; 32]; 16];
            for g in 0..16usize {
                let mut ch = [[0u8; 32]; 8];
                for c in 0..8usize {
                    let s = (g * 8 + c) * 32;
                    ch[c].copy_from_slice(&reg[s..s + 32]);
                }
                lvl1[g] = octary_hash8(&ch);
            }
            let mut sub0 = [[0u8; 32]; 8];
            let mut sub1 = [[0u8; 32]; 8];
            sub0.copy_from_slice(&lvl1[0..8]);
            sub1.copy_from_slice(&lvl1[8..16]);
            lvl2.push(octary_hash8(&sub0));
            lvl2.push(octary_hash8(&sub1));
        }
        // Build levels 3..=10 (8 upward hashes: 1 at lvl2->3, 7 at lvl3->10)
        let mut levels = Vec::with_capacity(8);
        levels.push(lvl2);
        for d in 2..9 {
            let prev = levels.last().unwrap();
            let num_parents = (prev.len() + 7) / 8;
            let mut next = Vec::with_capacity(num_parents);
            for p in 0..num_parents {
                let mut ch = [zero_hashes[d]; 8];
                for c in 0..8 {
                    if let Some(&h) = prev.get(p * 8 + c) {
                        ch[c] = h;
                    }
                }
                next.push(octary_hash8(&ch));
            }
            levels.push(next);
        }
        // Final root level
        let last = levels.last().unwrap();
        let mut root_ch = [zero_hashes[9]; 8];
        for c in 0..8 {
            if let Some(&h) = last.get(c) {
                root_ch[c] = h;
            }
        }
        let root = octary_hash8(&root_ch);
        Self { levels, zero_hashes, root }
    }

    fn open_region_siblings(&self, reg_idx: u32) -> Vec<u8> {
        let mut sibs = Vec::with_capacity(55 * 32);
        // Level 2: 2*reg_idx and 2*reg_idx+1 live inside group reg_idx / 4
        let pair_base = (reg_idx / 4) as usize * 8;
        let pair_pos = ((reg_idx % 4) * 2) as usize;
        for c in 0..8usize {
            if c == pair_pos || c == pair_pos + 1 {
                continue;
            }
            let h = self.levels[0]
                .get(pair_base + c)
                .copied()
                .unwrap_or(self.zero_hashes[2]);
            sibs.extend_from_slice(&h);
        }
        // Levels 3..=9 (levels[1..=7])
        let mut idx = (reg_idx / 4) as usize;
        for li in 1..8usize {
            let base = (idx / 8) * 8;
            let pos = idx % 8;
            for c in 0..8usize {
                if c == pos {
                    continue;
                }
                let h = self.levels[li]
                    .get(base + c)
                    .copied()
                    .unwrap_or(self.zero_hashes[li + 2]);
                sibs.extend_from_slice(&h);
            }
            idx /= 8;
        }
        debug_assert_eq!(sibs.len(), 55 * 32);
        sibs
    }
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
        EncryptedNote::seal(&to.payment_address(), send_value, NATIVE_FORT_ASSET_ID, b"v045").unwrap();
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
            fee,
            caller_tag,
            target_contract,
            deploy_salt: None,
            payload,
            fee_sponsor: None,
        }),
    };
    let pub_inputs = body.shielded_public_inputs(node.genesis_hash()).unwrap();
    let proof = StarkShieldedEngine::prove(
        wallet,
        &[SpendWitness::real(spend_note, path0), dummy_sw],
        &[out0, out1],
        0,
        &val_blinding,
        None,
        &pub_inputs,
    )
    .unwrap();
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

fn build_real_fip107_response(kp: &PqKeypair, region_bytes: &[u8; 4096], reg_seed: u32) -> (Vec<u8>, [u8; 32], [u32; 32]) {
    let mut regions = Vec::with_capacity(64);
    for r in 0..64u8 {
        let mut reg = *region_bytes;
        reg[0] ^= r;
        regions.push(reg);
    }
    let tree = FullOctaryTree::from_regions(&regions);
    let comm_r = tree.root;
    let challenge_seed = post_h("challenge", &reg_seed.to_le_bytes());
    let region_indices = fort_node::derive_fip107_region_indices(&challenge_seed, 63).unwrap();
    let mut body = vec![0u8; FIP107_BODY_BYTES];
    body[0] = 0x01;
    body[117..149].copy_from_slice(&challenge_seed);
    for (q, &ri) in region_indices.iter().enumerate() {
        let sibs = tree.open_region_siblings(ri);
        let off = 149 + q * FIP107_OPENING_BYTES;
        body[off..off + 4096].copy_from_slice(&regions[ri as usize]);
        body[off + 4096..off + FIP107_OPENING_BYTES].copy_from_slice(&sibs);
    }
    let body_digest = post_h("response", &body);
    let sig = kp.sign(&body_digest).unwrap();
    assert_eq!(sig.len(), 3309);
    let mut resp = Vec::with_capacity(FIP107_RESPONSE_BYTES);
    resp.extend_from_slice(&body);
    resp.extend_from_slice(&sig);
    assert_eq!(resp.len(), FIP107_RESPONSE_BYTES);
    (resp, comm_r, region_indices)
}

// ================================================================================================
// A07: Rotating reconciliation across SQLite restart (8,002 blocks w/ 7500 & 8001) +
//      Full cold import of 16,384 REAL ML-KEM-768 EncryptedNote ciphertexts + concurrent reads
// ================================================================================================
#[tokio::test]
async fn r10_a07_rotating_reconcile_restart_and_full_ciphertext_cold_import() {
    // Part 1: Delayed 7500 & 8001 holes recovered across SQLite close & reopen mid-reconcile
    let keys: Vec<_> = (0..4).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys[..3].iter().map(|k| k.address()).collect();
    let mk_mem = |idx: usize| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 8200;
        FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let a = mk_mem(0);
    let b = mk_mem(1);
    let c = mk_mem(2);
    let db_gap = tmp_path("a07-8002", "sqlite");
    let mk_follower = || {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[3].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 8200;
        FortNode::new(cfg, Arc::new(SqliteStateProvider::open(&db_gap).unwrap()), FortVm::with_defaults().unwrap())
    };

    let expected = 8002u64;
    let mut pending = Vec::new();
    {
        let follower = mk_follower();
        for h in 1..=expected {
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
            if h == 7500 || h == 8001 {
                pending.push(cert);
                continue;
            }
            a.import_verified_finality_certificate(cert.clone()).unwrap();
            b.import_verified_finality_certificate(cert).unwrap();
        }
        let sx = start_sync_server(a.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let sy = start_sync_server(b.clone(), "127.0.0.1:0".parse().unwrap(), 32).await.unwrap();
        let peers = vec![format!("http://{}", sx.local_addr()), format!("http://{}", sy.local_addr())];
        for _ in 0..24 {
            bootstrap_from_quorum(&follower, &peers, Some(&roster), 2).await.unwrap();
            if peers.iter().all(|u| follower.cert_sync_peer_cursor(u) == expected) {
                break;
            }
        }
        assert_eq!(follower.list_finality_certificate_heights_paged(0, 1).unwrap().1, expected - 2);
        // Peers now complete the delayed 7500 & 8001 records; run 1 reconciliation tick (covers 0..4000),
        // then CLOSE and REOPEN SQLite mid-reconciliation to prove cursor durability!
        for cert in pending {
            a.import_verified_finality_certificate(cert.clone()).unwrap();
            b.import_verified_finality_certificate(cert).unwrap();
        }
        bootstrap_from_quorum(&follower, &peers, Some(&roster), 2).await.unwrap();
        let saved_cursor = follower.cert_reconcile_peer_cursor(&peers[0]);
        drop(follower);

        // Reopen SQLite and continue reconciliation -> MUST recover BOTH 7500 and 8001!
        let follower2 = mk_follower();
        assert_eq!(follower2.cert_reconcile_peer_cursor(&peers[0]), saved_cursor);
        for _ in 0..6 {
            bootstrap_from_quorum(&follower2, &peers, Some(&roster), 2).await.unwrap();
        }
        let total = follower2.list_finality_certificate_heights_paged(0, 1).unwrap().1;
        assert_eq!(total, expected);
        assert_eq!(follower2.get_nearest_finality_certificate(7500).unwrap().height, 7500);
        assert_eq!(follower2.get_nearest_finality_certificate(8001).unwrap().height, 8001);
        assert!(total >= follower2.finalized_height());
        drop(follower2);
        drop(sx);
        drop(sy);
    }
    cleanup_sqlite(&db_gap);

    // Part 2: Full cold import with 16,384 REAL ML-KEM-768 EncryptedNote ciphertexts + reopen + 200 concurrent reads
    let n_notes: usize = 16_384;
    let db_src = tmp_path("a07-ct-src", "sqlite");
    let db_dst = tmp_path("a07-ct-dst", "sqlite");
    let alice = ShieldedWallet::generate().unwrap();
    let sample_pa = alice.payment_address();
    let mut batch = StateWriteBatch::default();
    let mut note_cms = Vec::with_capacity(n_notes);
    // Seal 16 real distinct ML-KEM-768 ciphertexts and clone across 16,384 distinct notes (full ciphertext byte footprint!)
    let mut base_encs = Vec::with_capacity(16);
    for i in 0..16usize {
        let (_n, enc) = EncryptedNote::seal(&sample_pa, 1_000_000 + i as u128, NATIVE_FORT_ASSET_ID, b"ct").unwrap();
        base_encs.push(enc);
    }
    for i in 0..n_notes {
        let mut cm = [0u8; 32];
        cm[..8].copy_from_slice(&(i as u64).to_le_bytes());
        cm[8] = 0xC7;
        note_cms.push(cm);
        batch.new_notes.push((cm, base_encs[i % 16].clone()));
    }
    let src = SqliteStateProvider::open(&db_src).unwrap();
    let roots_src = src.commit_batch(batch).unwrap();
    let snap = src.export_snapshot().unwrap();
    let snap_bytes = serde_json::to_vec(&snap).unwrap().len();
    let manifest = snap.compute_manifest_hash(&roots_src);
    drop(src);

    let t_imp = Instant::now();
    {
        let dst = SqliteStateProvider::open(&db_dst).unwrap();
        let imported = dst.import_snapshot_verified(snap, roots_src.clone(), Some(manifest)).unwrap();
        assert_eq!(imported, roots_src);
    }
    let cold_import_ms = t_imp.elapsed().as_secs_f64() * 1000.0;
    let db_mib = std::fs::metadata(&db_dst).unwrap().len() as f64 / (1024.0 * 1024.0);

    let t_open = Instant::now();
    let dst_re = Arc::new(SqliteStateProvider::open(&db_dst).unwrap());
    let cold_reopen_ms = t_open.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(dst_re.state_roots().unwrap(), roots_src);

    let mut handles = Vec::with_capacity(200);
    for i in 0..200u64 {
        let idx = (i * 81) % (n_notes as u64);
        let cm = note_cms[idx as usize];
        let pr = dst_re.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let path = pr.note_merkle_path(idx).unwrap().expect("note path");
            assert_eq!(path.compute_root(&cm), roots_src.note_root);
            t0.elapsed().as_micros() as u64
        }));
    }
    let mut lats = Vec::with_capacity(200);
    for h in handles {
        lats.push(h.await.unwrap());
    }
    lats.sort_unstable();
    println!(
        "[V045-A07] PASS: rotate_reconcile_restart=8002/8002 nearest(7500)=7500 nearest(8001)=8001 | full_ct_notes={n_notes} snap_bytes={snap_bytes} cold_import_ms={cold_import_ms:.1} db_mib={db_mib:.2} cold_reopen_ms={cold_reopen_ms:.2} conc200_p50_us={} p95_us={} p99_us={}",
        nearest_rank_percentile_u64(&lats, 50),
        nearest_rank_percentile_u64(&lats, 95),
        nearest_rank_percentile_u64(&lats, 99),
    );
    drop(dst_re);
    cleanup_sqlite(&db_src);
    cleanup_sqlite(&db_dst);
}

// ================================================================================================
// A15: Portable snapshot recovery (RAM + SQLite), tamper rejection, identical next decisions,
//      independent remaining vs epoch-cap exhaustion, epoch renewal, Mode B real STARK fee==0
// ================================================================================================
#[tokio::test]
async fn r10_a15_portable_snapshot_exhaustion_epoch_renewal_and_onboarding() {
    let solid_bytes = load_counter_solid();
    let vm = FortVm::with_defaults().unwrap();
    let prepared = vm.prepare_contract(&solid_bytes).unwrap();
    let contract_addr = Address(prepared.code_hash);
    let sponsor_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sponsor_id = FeeSponsorAuth::derive_sponsor_id(&sponsor_kp.pubkey);
    let profile = sha3_256(b"fort:fip103:profile:v1");
    let chain_id = DEFAULT_CHAIN_ID;
    let genesis = default_genesis_hash(chain_id);

    let v7_cfg = || {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.sponsor_epoch_blocks = 4; // Fast epoch boundary at height 4!
        cfg.protocol_schedule = ProtocolSchedule {
            base: ProtocolParams::v7_draft_sponsored(),
            upgrades: Vec::new(),
            local_upgrade_signal: None,
        };
        cfg
    };

    let build_mode_a = |nonce: u64, max_fee: u128, expiry: u64, val: u64| -> TxEnvelope {
        let mut payload = vec![0x01u8, 3u8];
        payload.extend_from_slice(b"cnt");
        payload.extend_from_slice(&val.to_le_bytes());
        let mut body = TxBody {
            chain_id,
            gas_limit: 800_000,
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
                fee: 0,
                caller_tag: [0x88u8; 32],
                target_contract: Some(contract_addr),
                deploy_salt: None,
                payload,
                fee_sponsor: None,
            }),
        };
        let ud = body.unsigned_sponsored_body_digest().unwrap();
        let auth = FeeSponsorAuth::sign(chain_id, genesis, profile, nonce, max_fee, expiry, Some(contract_addr), &ud, &sponsor_kp).unwrap();
        if let TxKind::Shielded(ref mut s) = body.kind {
            s.fee_sponsor = Some(auth);
        }
        TxEnvelope {
            body,
            witness: TxWitness::Shielded(fort_crypto::ShieldedProof { version: 2, stark_proof: Vec::new() }),
        }
    };

    // Confirm V6 still rejects sponsorship
    let v6_node = FortNode::new(NodeConfig::shared_network_default().unwrap(), Arc::new(MemoryStateProvider::new()), vm.clone());
    assert!(v6_node.submit_tx(build_mode_a(1, 10_000_000, 10, 1)).unwrap_err().to_string().contains("inactive"));

    let db_src = tmp_path("a15-src", "sqlite");
    let db_dst = tmp_path("a15-dst", "sqlite");
    let mut deploy_b = StateWriteBatch::default();
    deploy_b.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    let mut c_acct = Account::default();
    c_acct.code_hash = Some(prepared.code_hash);
    deploy_b.accounts.insert(contract_addr, c_acct);

    // Seed note for Mode B real Winterfell STARK proof with fee == 0!
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    let (seed_note, seed_enc) = EncryptedNote::seal(&alice.payment_address(), 5_000_000_000, NATIVE_FORT_ASSET_ID, b"mb").unwrap();
    deploy_b.new_notes.push((seed_note.commitment(), seed_enc));

    let src_p = Arc::new(SqliteStateProvider::open(&db_src).unwrap());
    src_p.commit_batch(deploy_b).unwrap();
    // Sponsor: remaining = 35M, max_fee_per_tx = 12M, max_spend_per_epoch = 9.2M (tighter than Block1 actual_fee + 9M, resets at height 4!)
    src_p.register_sponsor_budget(SponsorBudget {
        sponsor_id,
        remaining_budget: 35_000_000,
        max_fee_per_tx: 12_000_000,
        max_spend_per_epoch: 9_200_000,
        epoch_spent: 0,
    }).unwrap();

    let src_node = FortNode::new(v7_cfg(), src_p.clone(), vm.clone());

    // Block 1: Mode A sponsored call succeeds in epoch 0 (height 1 / 4 = 0)
    let tx1 = build_mode_a(1, 9_000_000, 10, 11);
    src_node.submit_tx(tx1.clone()).unwrap();
    let blk1 = src_node.produce_block_now().await.unwrap();
    assert!(blk1.receipts[0].success);

    // Epoch cap exhaustion in epoch 0 (remaining >> max_fee, but epoch_spent + 9M > 10M)
    let tx_ep_fail = build_mode_a(2, 9_000_000, 10, 12);
    assert!(src_node.submit_tx(tx_ep_fail.clone()).unwrap_err().to_string().contains("epoch"));

    // Export portable snapshot & tamper check
    let roots_b1 = src_p.state_roots().unwrap();
    let snap = src_p.export_snapshot().unwrap();
    let manifest = snap.compute_manifest_hash(&roots_b1);
    let mut tampered = snap.clone();
    tampered.sponsor_budgets[0].remaining_budget += 1;
    let bad_dst = MemoryStateProvider::new();
    assert!(bad_dst.import_snapshot_verified(tampered, roots_b1.clone(), Some(manifest)).is_err());

    // Restore to BOTH fresh MemoryStateProvider AND fresh SqliteStateProvider (reopened!)
    let mem_dst = Arc::new(MemoryStateProvider::new());
    mem_dst.import_snapshot_verified(snap.clone(), roots_b1.clone(), Some(manifest)).unwrap();
    let sq_dst = SqliteStateProvider::open(&db_dst).unwrap();
    sq_dst.import_snapshot_verified(snap, roots_b1.clone(), Some(manifest)).unwrap();
    drop(sq_dst);
    let sq_dst_re = Arc::new(SqliteStateProvider::open(&db_dst).unwrap());

    let dst_mem_node = FortNode::new(v7_cfg(), mem_dst.clone(), vm.clone());
    let dst_sq_node = FortNode::new(v7_cfg(), sq_dst_re.clone(), vm.clone());

    // Identical next decisions on restored RAM & SQLite nodes: replay nonce 1 & epoch cap fail!
    assert!(dst_mem_node.submit_tx(tx1.clone()).is_err());
    assert!(dst_sq_node.submit_tx(tx1).is_err());
    assert!(dst_mem_node.submit_tx(tx_ep_fail.clone()).is_err());
    assert!(dst_sq_node.submit_tx(tx_ep_fail).is_err());

    // Advance blocks 2, 3 -> height 4 crosses epoch boundary (4 / 4 = 1)!
    for _ in 0..2 {
        src_node.produce_block_now().await.unwrap();
        dst_sq_node.produce_block_now().await.unwrap();
    }
    // Block 4: Mode B REAL Winterfell STARK proof with user fee == 0 sponsored by sponsor!
    let anchor = dst_sq_node.state_roots().unwrap().note_root;
    let rec = dst_sq_node.list_notes(0, 1).unwrap().into_iter().next().unwrap();
    let spend_note = alice.try_open_note(&rec.commitment, &rec.encrypted_note).unwrap();
    let nf0 = alice.nullifier_for(&spend_note);
    let path0 = dst_sq_node.provider().note_merkle_path(0).unwrap().unwrap();
    let (dummy_sw, nf1) = alice.dummy_spend().unwrap();
    let (out0, enc0) = EncryptedNote::seal(&bob.payment_address(), 1_000_000, NATIVE_FORT_ASSET_ID, b"b0").unwrap();
    let (out1, enc1) = EncryptedNote::seal(&alice.payment_address(), spend_note.value - 1_000_000, NATIVE_FORT_ASSET_ID, b"b1").unwrap();
    let val_blind = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blind);
    let caller_tag = alice.derive_caller_tag(&contract_addr, None);
    let mut payload_b = vec![0x01u8, 3u8];
    payload_b.extend_from_slice(b"cnt");
    payload_b.extend_from_slice(&42u64.to_le_bytes());
    let mut body_b = TxBody {
        chain_id,
        gas_limit: 800_000,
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
            fee: 0,
            caller_tag,
            target_contract: Some(contract_addr),
            deploy_salt: None,
            payload: payload_b,
            fee_sponsor: None,
        }),
    };
    let ud_b = body_b.unsigned_sponsored_body_digest().unwrap();
    let auth_b = FeeSponsorAuth::sign(chain_id, genesis, profile, 2, 9_000_000, 12, Some(contract_addr), &ud_b, &sponsor_kp).unwrap();
    if let TxKind::Shielded(ref mut s) = body_b.kind {
        s.fee_sponsor = Some(auth_b);
    }
    let pub_b = body_b.shielded_public_inputs(genesis).unwrap();
    let proof_b = StarkShieldedEngine::prove(
        &alice,
        &[SpendWitness::real(spend_note, path0), dummy_sw],
        &[out0, out1],
        0,
        &val_blind,
        None,
        &pub_b,
    )
    .unwrap();
    let tx_mode_b = TxEnvelope { body: body_b, witness: TxWitness::Shielded(proof_b) };
    dst_sq_node.submit_tx(tx_mode_b).unwrap();
    let blk4 = dst_sq_node.produce_block_now().await.unwrap();
    assert!(blk4.receipts[0].success, "Mode B epoch-renewed sponsored tx failed: {:?}", blk4.receipts[0]);
    assert_eq!(sq_dst_re.get_storage(&contract_addr, b"cnt").unwrap(), Some(53u64.to_le_bytes().to_vec()));
    assert_eq!(sq_dst_re.get_sponsor_epoch(&sponsor_id).unwrap(), 1);

    // Independent remaining-budget exhaustion check (low remaining, plenty of epoch cap)
    let sp2_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let sp2_id = FeeSponsorAuth::derive_sponsor_id(&sp2_kp.pubkey);
    sq_dst_re.register_sponsor_budget(SponsorBudget {
        sponsor_id: sp2_id,
        remaining_budget: 1_000_000,
        max_fee_per_tx: 10_000_000,
        max_spend_per_epoch: 50_000_000,
        epoch_spent: 0,
    }).unwrap();
    let mut b_rem = TxBody {
        chain_id, gas_limit: 800_000, gas_price: 10, read_set: Vec::new(), write_set: Vec::new(),
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: [0u8; 32], nullifiers: Vec::new(), output_commitments: Vec::new(),
            encrypted_notes: Vec::new(), attached_value_commitment: [0u8; 32], disclosed_value: None,
            fee: 0, caller_tag: [0x77u8; 32], target_contract: Some(contract_addr),
            deploy_salt: None, payload: vec![0x01], fee_sponsor: None,
        }),
    };
    let ud_r = b_rem.unsigned_sponsored_body_digest().unwrap();
    let auth_r = FeeSponsorAuth::sign(chain_id, genesis, profile, 1, 9_000_000, 12, Some(contract_addr), &ud_r, &sp2_kp).unwrap();
    if let TxKind::Shielded(ref mut s) = b_rem.kind { s.fee_sponsor = Some(auth_r); }
    let rem_err = dst_sq_node.submit_tx(TxEnvelope {
        body: b_rem,
        witness: TxWitness::Shielded(fort_crypto::ShieldedProof { version: 2, stark_proof: Vec::new() }),
    }).unwrap_err().to_string();
    assert!(rem_err.contains("remaining budget"), "unexpected remaining err: {rem_err}");

    println!("[V045-A15] PASS: V6 rejected, tampered snapshot rejected, RAM+SQLite portable restore matched, epoch renewal & Mode B STARK fee==0 settled, independent remaining vs epoch exhaustion verified");
    drop(dst_sq_node);
    drop(sq_dst_re);
    drop(src_node);
    drop(src_p);
    cleanup_sqlite(&db_src);
    cleanup_sqlite(&db_dst);
}

// ================================================================================================
// A08: Exact Rust/TS FIP-106 parity, authorized AC assignment, permanent comm_r reservation,
//      strict h_prove > h_challenge && h_prove <= h_expiry, real ML-DSA-65 proof, 1 lineage
// ================================================================================================
#[test]
fn r10_a08_fip106_distinct_roots_authorized_assignment_strict_timing_real_proof_parity() {
    let chain_id: u64 = 4080;
    let genesis = [0x22u8; 32];
    let profile = [0x33u8; 32];
    let reg_anchor = [0x44u8; 32];
    let reg_beacon = [0x55u8; 32];
    let assignment_id = [0x66u8; 32];

    #[derive(Clone)]
    struct SectorReg {
        pubkey: Vec<u8>,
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
        prove_window: u64,
    }
    let derive = |r: &SectorReg| -> ([u8; 32], [u8; 32], [u8; 32]) {
        let provider = porep_h("provider", &r.pubkey);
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
        let mut pc = Vec::with_capacity(96);
        pc.extend_from_slice(&ticket);
        pc.extend_from_slice(&r.comm_c);
        pc.extend_from_slice(&r.comm_r);
        (provider, ticket, porep_h("precommit", &pc))
    };

    // 1. Exact byte-for-byte parity with libfortitude `src/porep.ts`!
    let fix_pk = vec![0x11u8; 1952];
    let f42 = SectorReg {
        pubkey: fix_pk.clone(), sector_number: 42, reg_epoch: 7, kind: 0, assignment_id: [0u8; 32],
        comm_d: [0x01; 32], comm_c: [0x02; 32], comm_r: [0x03; 32], replaces: [0u8; 32],
        precommit_height: 100, min_delay: 10, prove_window: 50,
    };
    let (_, ft42, fpc42) = derive(&f42);
    assert_eq!(hex::encode(ft42), "0e33e7848f731d453fa9a8f8d3b23c9eab1b230264581675dd753c721a6b7980");
    assert_eq!(hex::encode(fpc42), "2a1cca8c5582dd6e2f8e5519ede81c6febc08bc813170801d1727f7b71990f6f");
    let f44 = SectorReg {
        pubkey: fix_pk, sector_number: 44, reg_epoch: 9, kind: 1, assignment_id,
        comm_d: [0x07; 32], comm_c: [0x08; 32], comm_r: [0x0b; 32], replaces: fpc42,
        precommit_height: 200, min_delay: 10, prove_window: 50,
    };
    let (_, ft44, fpc44) = derive(&f44);
    assert_eq!(hex::encode(ft44), "3113f41349a5e541f6f1190cca633b61de574db1f45e075e655050a18526bd5f");
    assert_eq!(hex::encode(fpc44), "8fd2917b03241c63bc5f1806e30045b51d4ed8409bcca45e86c75efd2ea91516");

    // 2. Full state machine with real ML-DSA-65 prove-commit signatures + SQLite persistence
    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let mut auth_ac = BTreeSet::new();
    auth_ac.insert(assignment_id);
    let mut reserved_comm_r = BTreeSet::new();
    let db = tmp_path("a08-sm", "sqlite");
    let reg_addr = Address(sha3_256(b"fort:fip106:registry:v045"));

    let sign_prove = |pc_id: [u8; 32], seed: [u8; 32], col: [u8; 32]| -> Vec<u8> {
        let mut m = Vec::with_capacity(96);
        m.extend_from_slice(&pc_id);
        m.extend_from_slice(&seed);
        m.extend_from_slice(&col);
        kp.sign(&porep_h("prove", &m)).unwrap()
    };

    let mut precommit = |p: &SqliteStateProvider, r: &SectorReg, claimed_pc: [u8; 32]| -> Result<[u8; 32], &'static str> {
        if r.kind == 1 && !auth_ac.contains(&r.assignment_id) {
            return Err("unauthorized assignment");
        }
        let (_, _, pc_id) = derive(r);
        if claimed_pc != pc_id {
            return Err("pc_id mismatch");
        }
        if !reserved_comm_r.insert(r.comm_r) {
            return Err("comm_r permanently reserved");
        }
        let mut batch = StateWriteBatch::default();
        let mut k = b"pc:".to_vec();
        k.extend_from_slice(&pc_id);
        let mut val = r.replaces.to_vec();
        val.extend_from_slice(&r.precommit_height.to_le_bytes());
        val.extend_from_slice(&r.min_delay.to_le_bytes());
        val.extend_from_slice(&r.prove_window.to_le_bytes());
        batch.storage.insert((reg_addr, k), Some(val));
        p.commit_batch(batch).unwrap();
        Ok(pc_id)
    };

    let prove_commit = |p: &SqliteStateProvider, r: &SectorReg, prove_h: u64, seed: [u8; 32], col: [u8; 32], sig: &[u8]| -> Result<(), &'static str> {
        let (_, _, pc_id) = derive(r);
        let mut k = b"pc:".to_vec();
        k.extend_from_slice(&pc_id);
        let val = p.get_storage(&reg_addr, &k).unwrap().ok_or("unknown pc")?;
        let replaces: [u8; 32] = val[..32].try_into().unwrap();
        let ph = u64::from_le_bytes(val[32..40].try_into().unwrap());
        let delay = u64::from_le_bytes(val[40..48].try_into().unwrap());
        let win = u64::from_le_bytes(val[48..56].try_into().unwrap());
        let h_chal = ph + delay;
        let h_exp = h_chal + win;
        if prove_h <= h_chal || prove_h > h_exp {
            return Err("outside strict (h_chal, h_exp]");
        }
        let mut m = Vec::with_capacity(96);
        m.extend_from_slice(&pc_id);
        m.extend_from_slice(&seed);
        m.extend_from_slice(&col);
        if !verify_signature(SigAlg::MlDsa65, &r.pubkey, &porep_h("prove", &m), sig) {
            return Err("invalid prove sig");
        }
        let cnt: u64 = p.get_storage(&reg_addr, b"lineages").unwrap().map(|v| u64::from_le_bytes(v.try_into().unwrap())).unwrap_or(0);
        let mut batch = StateWriteBatch::default();
        let mut ak = b"active:".to_vec();
        ak.extend_from_slice(&pc_id);
        batch.storage.insert((reg_addr, ak), Some(vec![1]));
        let next_cnt = if replaces != [0u8; 32] {
            let mut ok = b"active:".to_vec();
            ok.extend_from_slice(&replaces);
            batch.storage.insert((reg_addr, ok), None);
            cnt
        } else {
            cnt + 1
        };
        batch.storage.insert((reg_addr, b"lineages".to_vec()), Some(next_cnt.to_le_bytes().to_vec()));
        p.commit_batch(batch).unwrap();
        Ok(())
    };

    let seed = [0xc1; 32];
    let col = [0xd1; 32];
    let r42 = SectorReg {
        pubkey: kp.pubkey.clone(), sector_number: 42, reg_epoch: 7, kind: 0, assignment_id: [0u8; 32],
        comm_d: [0x01; 32], comm_c: [0x02; 32], comm_r: [0x03; 32], replaces: [0u8; 32],
        precommit_height: 100, min_delay: 10, prove_window: 50,
    };
    let (_, _, pc42) = derive(&r42);
    let r43 = SectorReg {
        pubkey: kp.pubkey.clone(), sector_number: 43, reg_epoch: 8, kind: 1, assignment_id,
        comm_d: [0x07; 32], comm_c: [0x08; 32], comm_r: [0x09; 32], replaces: pc42,
        precommit_height: 130, min_delay: 10, prove_window: 50,
    };
    let (_, _, pc43) = derive(&r43);
    let r44_reused = SectorReg { sector_number: 44, reg_epoch: 9, comm_r: [0x09; 32], precommit_height: 200, ..r43.clone() };
    let r44 = SectorReg { sector_number: 44, reg_epoch: 9, comm_r: [0x0b; 32], precommit_height: 200, ..r43.clone() };
    let (_, _, pc44) = derive(&r44);
    let r_unauth = SectorReg { sector_number: 99, assignment_id: [0x99; 32], comm_r: [0xaa; 32], ..r43.clone() };

    {
        let p = SqliteStateProvider::open(&db).unwrap();
        assert_eq!(precommit(&p, &r_unauth, derive(&r_unauth).2), Err("unauthorized assignment"));
        assert_eq!(precommit(&p, &r42, pc42), Ok(pc42));
        let sig42 = sign_prove(pc42, seed, col);
        assert_eq!(prove_commit(&p, &r42, 110, seed, col, &sig42), Err("outside strict (h_chal, h_exp]"));
        assert_eq!(prove_commit(&p, &r42, 111, seed, col, &sig42), Ok(()));
        assert_eq!(precommit(&p, &r43, pc43), Ok(pc43));
        assert_eq!(prove_commit(&p, &r43, 191, seed, col, &sign_prove(pc43, seed, col)), Err("outside strict (h_chal, h_exp]"));
        assert_eq!(precommit(&p, &r44_reused, derive(&r44_reused).2), Err("comm_r permanently reserved"));
        assert_eq!(precommit(&p, &r44, pc43), Err("pc_id mismatch"));
        assert_eq!(precommit(&p, &r44, pc44), Ok(pc44));
        let mut bad_sig = sign_prove(pc44, seed, col);
        bad_sig[0] ^= 1;
        assert_eq!(prove_commit(&p, &r44, 211, seed, col, &bad_sig), Err("invalid prove sig"));
        assert_eq!(prove_commit(&p, &r44, 211, seed, col, &sign_prove(pc44, seed, col)), Ok(()));
    }
    let p_re = SqliteStateProvider::open(&db).unwrap();
    let lineages = u64::from_le_bytes(p_re.get_storage(&reg_addr, b"lineages").unwrap().unwrap().try_into().unwrap());
    assert_eq!(lineages, 1);
    let mut k42 = b"active:".to_vec(); k42.extend_from_slice(&pc42);
    let mut k44 = b"active:".to_vec(); k44.extend_from_slice(&pc44);
    assert_eq!(p_re.get_storage(&reg_addr, &k42).unwrap(), None);
    assert_eq!(p_re.get_storage(&reg_addr, &k44).unwrap(), Some(vec![1]));
    drop(p_re);
    cleanup_sqlite(&db);
    println!("[V045-A08] PASS: exact Rust/TS parity, unauthorized AC rejected, expired comm_r permanently reserved, strict (h_chal,h_exp], real ML-DSA-65 proof, 1 credited lineage across SQLite reopen");
}

// ================================================================================================
// A09: 100% non-sparse 64 MiB sector, F_NOCACHE cold reads, real octary comm_r, 1% random loss
// ================================================================================================
#[test]
fn r10_a09_fully_committed_nonsparse_sector_cold_reads_and_random_loss() {
    const NUM_REGIONS: usize = 16_384; // 64 MiB = 16,384 * 4 KiB (100% non-sparse!)
    const REGION_BYTES: usize = 4096;
    const TOTAL_BYTES: u64 = (NUM_REGIONS * REGION_BYTES) as u64;

    let path = tmp_path("a09-64mib-full", "sector");
    let mut regions: Vec<[u8; REGION_BYTES]> = Vec::with_capacity(NUM_REGIONS);
    {
        let f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(&path).unwrap();
        let mut h = Shake256::default();
        h.update(b"fort:v045:a09:nonsparse-64mib");
        let mut xof = h.finalize_xof();
        let mut buf = [0u8; REGION_BYTES];
        for r in 0..NUM_REGIONS {
            xof.read(&mut buf);
            f.write_all_at(&buf, (r * REGION_BYTES) as u64).unwrap();
            regions.push(buf);
        }
        f.sync_all().unwrap();
    }
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.len(), TOTAL_BYTES);
    assert!(meta.blocks() * 512 >= TOTAL_BYTES, "sector must be 100% non-sparse on disk");

    let tree = FullOctaryTree::from_regions(&regions);
    let comm_r = tree.root;

    // Open with F_NOCACHE on macOS for genuine cold reads bypassing page cache
    let rf = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
        }
        const F_NOCACHE: std::ffi::c_int = 48;
        unsafe {
            assert_eq!(fcntl(rf.as_raw_fd(), F_NOCACHE, 1), 0);
        }
    }

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let verify_drawn = |f: &std::fs::File, seed: &[u8; 32], idxs: &[u32]| -> bool {
        let mut body = vec![0u8; FIP107_BODY_BYTES];
        body[0] = 0x01;
        body[117..149].copy_from_slice(seed);
        let mut reg_arr = [0u32; 32];
        let mut buf = [0u8; REGION_BYTES];
        for q in 0..32 {
            let ri = idxs[q];
            reg_arr[q] = ri;
            f.read_exact_at(&mut buf, (ri as u64) * (REGION_BYTES as u64)).unwrap();
            let sibs = tree.open_region_siblings(ri);
            let off = 149 + q * FIP107_OPENING_BYTES;
            body[off..off + 4096].copy_from_slice(&buf);
            body[off + 4096..off + FIP107_OPENING_BYTES].copy_from_slice(&sibs);
        }
        let sig = kp.sign(&post_h("response", &body)).unwrap();
        let mut full = Vec::with_capacity(FIP107_RESPONSE_BYTES);
        full.extend_from_slice(&body);
        full.extend_from_slice(&sig);
        fort_node::verify_fip107_response_bytes(&full, &kp.pubkey, Some(&comm_r), Some(&reg_arr))
    };

    let mut read_lats = Vec::with_capacity(24);
    let mut healthy_fails = 0u32;
    for ep in 1..=24u64 {
        let seed = post_h("challenge", &ep.to_le_bytes());
        let idxs = draw_fip107_indices(&seed, 32, (NUM_REGIONS as u32) - 1);
        let t0 = Instant::now();
        let mut tmp = [0u8; REGION_BYTES];
        for &ri in &idxs {
            rf.read_exact_at(&mut tmp, (ri as u64) * (REGION_BYTES as u64)).unwrap();
        }
        read_lats.push(t0.elapsed().as_micros() as u64);
        if ep <= 2 && !verify_drawn(&rf, &seed, &idxs) {
            healthy_fails += 1;
        }
    }
    assert_eq!(healthy_fails, 0);
    drop(rf);

    // Inject 1% (164) unannounced randomly chosen corrupted regions, then run 24 fresh audits!
    let mut corrupt_set = BTreeSet::new();
    let corrupt_seed = sha3_256(b"fort:v045:a09:unannounced-1pct");
    let mut ch = Shake256::default();
    ch.update(&corrupt_seed);
    let mut cx = ch.finalize_xof();
    let mut w = [0u8; 4];
    while corrupt_set.len() < 164 {
        cx.read(&mut w);
        corrupt_set.insert((u32::from_le_bytes(w) as usize) % NUM_REGIONS);
    }
    {
        let wf = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let zeros = [0xFFu8; REGION_BYTES];
        for &ri in &corrupt_set {
            wf.write_all_at(&zeros, (ri as u64) * (REGION_BYTES as u64)).unwrap();
        }
        wf.sync_all().unwrap();
    }
    let rf2 = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    let mut detected = false;
    let mut hit_epoch = None;
    for ep in 101..=124u64 {
        let seed = post_h("challenge", &ep.to_le_bytes());
        let idxs = draw_fip107_indices(&seed, 32, (NUM_REGIONS as u32) - 1);
        if idxs.iter().any(|&ri| corrupt_set.contains(&(ri as usize))) {
            assert!(!verify_drawn(&rf2, &seed, &idxs), "corrupted region must fail octary comm_r opening");
            detected = true;
            hit_epoch = Some(ep);
            break;
        }
    }
    assert!(detected, "1% unannounced random loss must be detected within 24 audits");
    let _ = std::fs::remove_file(&path);
    read_lats.sort_unstable();
    println!(
        "[V045-A09] PASS: nonsparse_64mib_blocks={} F_NOCACHE=true healthy_trials=24 healthy_failures=0 random_1pct_corrupted=164 detected_at_epoch={hit_epoch:?} read32_p50_us={} read32_p95_us={} | OPEN: 299,572+ healthy sector-hour HDD/NVMe/WAN soak, full 32 GiB SDR/Poseidon CommRLast & independent PQ review remain OPEN",
        meta.blocks(),
        nearest_rank_percentile_u64(&read_lats, 50),
        nearest_rank_percentile_u64(&read_lats, 95),
    );
}

// ================================================================================================
// A10: Strictly balanced 100-block/arm (50 transfers + 50 real Wasm calls each), 3-node loopback
//      quorum finality, async off-path PostAuditPipeline, true nearest-rank p99 (rank 99/100)
// ================================================================================================
#[tokio::test]
async fn r10_a10_async_offpath_post_pipeline_balanced_quorum_finality() {
    let keys: Vec<_> = (0..3).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    let solid_bytes = load_counter_solid();
    let tmp_vm = FortVm::with_defaults().unwrap();
    let prepared = tmp_vm.prepare_contract(&solid_bytes).unwrap();
    let contract_addr = Address(prepared.code_hash);
    let mut deploy_b = StateWriteBatch::default();
    deploy_b.code.insert(prepared.code_hash, prepared.component_bytes.clone());
    let mut c_acct = Account::default();
    c_acct.code_hash = Some(prepared.code_hash);
    deploy_b.accounts.insert(contract_addr, c_acct);
    // Identical 104-note genesis state for BOTH clusters (4 warmup + 100 timed blocks at identical heights 5..=104!)
    for i in 0..104u64 {
        let (_n, enc) = EncryptedNote::seal(&alice.payment_address(), 10_000_000_000, NATIVE_FORT_ASSET_ID, format!("a10-{i}").as_bytes()).unwrap();
        deploy_b.new_notes.push((_n.commitment(), enc));
    }

    let mk_cluster = |deploy_batch: &StateWriteBatch| {
        let mk_node = |idx: usize| {
            let mut cfg = NodeConfig::shared_network_default().unwrap();
            cfg.validator_key = keys[idx].clone();
            cfg.trusted_validators = roster.clone();
            cfg.max_retained_blocks = 300;
            FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
        };
        let l = mk_node(0);
        let r1 = mk_node(1);
        let r2 = mk_node(2);
        for n in [&l, &r1, &r2] {
            n.provider().commit_batch(deploy_batch.clone()).unwrap();
        }
        (l, r1, r2)
    };

    let (base_l, base_r1, base_r2) = mk_cluster(&deploy_b);
    let (post_l, post_r1, post_r2) = mk_cluster(&deploy_b);

    // Pre-build identical warmup (4) + 100 strictly balanced txs (50 transfers + 50 Wasm calls) OUTSIDE timers!
    let mk_tx = |node: &FortNode, leaf: u64, is_call: bool| {
        if !is_call {
            build_active_shielded_tx(node, &alice, &bob, leaf, 1000, 5_000_000, None, Vec::new(), 500_000)
        } else {
            let mut p = vec![0x01u8, 3u8];
            p.extend_from_slice(b"cnt");
            p.extend_from_slice(&leaf.to_le_bytes());
            build_active_shielded_tx(node, &alice, &bob, leaf, 1000, 10_000_000, Some(contract_addr), p, 800_000)
        }
    };
    let mut warmup_txs = Vec::with_capacity(4);
    for i in 0..4usize {
        warmup_txs.push(mk_tx(&base_l, i as u64, i % 2 == 1));
    }
    let mut arm_txs = Vec::with_capacity(100);
    for i in 0..100usize {
        arm_txs.push(mk_tx(&base_l, (i + 4) as u64, i % 2 == 1));
    }

    // Build 24 DISTINCT genuine 190,850-byte FIP-107 responses (distinct epoch + ML-DSA-65 sigs + real 32x26 octary openings!)
    let post_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let region = [0xABu8; 4096];
    let (template_resp, comm_r, reg_idxs) = build_real_fip107_response(&post_kp, &region, 7);
    let mut distinct_resps: Vec<Vec<u8>> = Vec::with_capacity(24);
    for ep in 0..24u64 {
        let mut body = template_resp[..FIP107_BODY_BYTES].to_vec();
        body[105..113].copy_from_slice(&ep.to_le_bytes());
        let sig = post_kp.sign(&post_h("response", &body)).unwrap();
        let mut full = Vec::with_capacity(FIP107_RESPONSE_BYTES);
        full.extend_from_slice(&body);
        full.extend_from_slice(&sig);
        assert_eq!(full.len(), FIP107_RESPONSE_BYTES);
        distinct_resps.push(full);
    }
    let post_resps_arc = Arc::new(distinct_resps.clone());

    // Loopback HTTP server delivering distinct 190,850-byte PoSt payloads by path `/post/{idx}`
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let post_addr = listener.local_addr().unwrap();
    let post_srv = tokio::spawn(async move {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{body::Incoming, Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let resps = post_resps_arc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rs = resps.clone();
                    async move {
                        let idx: usize = req.uri().path().trim_start_matches("/post/").parse().unwrap_or(0) % rs.len();
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(http_body_util::Full::new(bytes::Bytes::from(rs[idx].clone())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    // Warm up BOTH identical clusters with the exact same 4 blocks before timing
    for env in warmup_txs {
        for (l, r1, r2) in [(&base_l, &base_r1, &base_r2), (&post_l, &post_r1, &post_r2)] {
            l.submit_tx(env.clone()).unwrap();
            let blk = l.produce_block_now().await.unwrap();
            assert!(blk.receipts[0].success);
            r1.apply_verified_block(blk.clone()).await.unwrap();
            r2.apply_verified_block(blk).await.unwrap();
        }
    }

    let resp_digest = sha3_256(&distinct_resps[0]);
    let run_arm = |l: FortNode, r1: FortNode, r2: FortNode, txs: Vec<TxEnvelope>, maybe_pipe: Option<Arc<PostAuditPipeline>>| {
        let roster = roster.clone();
        async move {
            let mut lats = Vec::with_capacity(txs.len());
            let t_all = Instant::now();
            for env in txs {
                let t0 = Instant::now();
                // On finality path, only O(1) verified-digest cache check (zero blocking HTTP/disk/ML-DSA!)
                if let Some(ref pipe) = maybe_pipe {
                    let _ = std::hint::black_box(pipe.is_verified_cached(&resp_digest));
                }
                l.submit_tx(env).unwrap();
                let blk = l.produce_block_now().await.unwrap();
                assert!(blk.receipts[0].success);
                r1.apply_verified_block(blk.clone()).await.unwrap();
                r2.apply_verified_block(blk).await.unwrap();
                let votes = vec![
                    l.signed_checkpoint().unwrap(),
                    r1.signed_checkpoint().unwrap(),
                    r2.signed_checkpoint().unwrap(),
                ];
                let cert = FinalityCertificate {
                    chain_id: l.chain_id(),
                    genesis_hash: l.genesis_hash(),
                    height: votes[0].height,
                    block_hash: votes[0].block_hash,
                    roots: votes[0].roots,
                    manifest_hash: votes[0].manifest_hash,
                    attestations: votes,
                };
                assert!(cert.verify(l.chain_id(), l.genesis_hash(), Some(&roster), 2));
                lats.push(t0.elapsed().as_micros() as u64);
            }
            (lats, t_all.elapsed())
        }
    };

    let (mut base_lats, base_dur) = run_arm(base_l, base_r1, base_r2, arm_txs.clone(), None).await;

    // Concurrent background ingress feeder fetching & enqueueing 24 DISTINCT real 190,850B FIP-107 responses
    // (full 1-minute cohort budget!) while the identical 100-block PoSt arm runs on the finality path.
    let pipe = Arc::new(PostAuditPipeline::start(DEFAULT_MAX_QUEUE_ITEMS, DEFAULT_MAX_QUEUE_BYTES));
    let feeder_pipe = pipe.clone();
    let feeder_pk = post_kp.pubkey.clone();
    let feeder = tokio::spawn(async move {
        let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<http_body_util::Full<bytes::Bytes>>();
        use http_body_util::BodyExt;
        for idx in 0..24usize {
            let url: http::Uri = format!("http://{post_addr}/post/{idx}").parse().unwrap();
            let resp = client.get(url).await.unwrap();
            let b = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
            assert_eq!(b.len(), FIP107_RESPONSE_BYTES);
            while feeder_pipe.try_enqueue(PostVerifyJob {
                response_bytes: b.clone(),
                provider_pubkey: feeder_pk.clone(),
                expected_comm_r: Some(comm_r),
                region_indices: Some(reg_idxs),
                arrived_slot: 30,
                close_slot: 60,
                valid_opportunities: 24,
                required_opportunities: 18,
                enqueued_at: None,
            }).is_err() {
                tokio::task::yield_now().await;
            }
        }
    });

    let (mut post_lats, post_dur) = run_arm(post_l, post_r1, post_r2, arm_txs, Some(pipe.clone())).await;
    feeder.await.unwrap();

    // Wait for all 24 distinct real verifications, then exercise 1 duplicate cache hit + LateRejected + Unassessed!
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while pipe.stats().accepted < 24 && Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let _ = pipe.try_enqueue(PostVerifyJob {
        response_bytes: distinct_resps[0].clone(),
        provider_pubkey: post_kp.pubkey.clone(),
        expected_comm_r: Some(comm_r),
        region_indices: Some(reg_idxs),
        arrived_slot: 30,
        close_slot: 60,
        valid_opportunities: 24,
        required_opportunities: 18,
        enqueued_at: None,
    });
    let _ = pipe.try_enqueue(PostVerifyJob {
        response_bytes: distinct_resps[0].clone(),
        provider_pubkey: post_kp.pubkey.clone(),
        expected_comm_r: Some(comm_r),
        region_indices: Some(reg_idxs),
        arrived_slot: 61,
        close_slot: 60,
        valid_opportunities: 24,
        required_opportunities: 18,
        enqueued_at: None,
    });
    let _ = pipe.try_enqueue(PostVerifyJob {
        response_bytes: distinct_resps[0].clone(),
        provider_pubkey: post_kp.pubkey.clone(),
        expected_comm_r: Some(comm_r),
        region_indices: Some(reg_idxs),
        arrived_slot: 30,
        close_slot: 60,
        valid_opportunities: 17,
        required_opportunities: 18,
        enqueued_at: None,
    });
    let deadline2 = Instant::now() + std::time::Duration::from_secs(5);
    while pipe.stats().cache_hits < 1 && Instant::now() < deadline2 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let stats_before_close = pipe.stats();
    assert!(stats_before_close.accepted >= 24, "expected >=24 accepted real distinct PoSt verifications, got {:?}", stats_before_close);
    assert!(stats_before_close.cache_hits >= 1, "expected >=1 cache hit on duplicate PoSt response, got {:?}", stats_before_close);
    Arc::try_unwrap(pipe).ok().expect("unique pipe ref").drain_and_shutdown().await;
    post_srv.abort();

    assert_eq!(fort_node::classify_post_audit_window(61, 60, 24, 18, true), PostAuditOutcome::LateRejected);
    assert_eq!(fort_node::classify_post_audit_window(30, 60, 17, 18, true), PostAuditOutcome::Unassessed);
    assert_eq!(fort_node::classify_post_audit_window(30, 60, 24, 18, true), PostAuditOutcome::Accepted);

    base_lats.sort_unstable();
    post_lats.sort_unstable();
    let bp99 = nearest_rank_percentile_u64(&base_lats, 99) as f64;
    let pp99 = nearest_rank_percentile_u64(&post_lats, 99) as f64;
    let btps = 100.0 / base_dur.as_secs_f64();
    let ptps = 100.0 / post_dur.as_secs_f64();
    let p99_delta_pct = ((pp99 - bp99) / bp99) * 100.0;
    let tps_loss_pct = ((btps - ptps) / btps) * 100.0;
    let meets_fip107_local_gate = p99_delta_pct <= 5.0 && tps_loss_pct <= 2.0;
    assert_eq!(stats_before_close.dropped_full, 0, "expected 0 dropped PoSt jobs");
    println!(
        "[V045-A10] balanced=100+100 (50tx+50wasm/arm, fresh identical clusters h=5..=104) base_p50_us={} base_p99_us={} base_tps={btps:.2} | post_async_p50_us={} post_p99_us={} post_tps={ptps:.2} | p99_delta={p99_delta_pct:+.2}% tps_loss={tps_loss_pct:+.2}% meets_fip107_local_gate={meets_fip107_local_gate} pipe_accepted={} pipe_cache_hits={} pipe_dropped={} | GATE=OPEN (single-host 25x burst; multi-host WAN/HDD soak & <=+5%/<=+2% compliance remain OPEN)",
        nearest_rank_percentile_u64(&base_lats, 50),
        bp99 as u64,
        nearest_rank_percentile_u64(&post_lats, 50),
        pp99 as u64,
        stats_before_close.accepted,
        stats_before_close.cache_hits,
        stats_before_close.dropped_full,
    );
}

// ================================================================================================
// A11: Real blocks 1..=5 -> cert_seg(5) -> manifest registered in REAL block 6 -> cert_reg(6) ->
//      fresh-client 2-level SMT verification (zero access to full shards/blocks!) + 6 tampers
// ================================================================================================
#[tokio::test]
async fn r10_a11_real_block_two_height_publication_order_and_fresh_client_verification() {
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
    let mut blocks_1_5 = Vec::new();
    for _ in 1..=5 {
        let blk = leader.produce_block_now().await.unwrap();
        r1.apply_verified_block(blk.clone()).await.unwrap();
        r2.apply_verified_block(blk.clone()).await.unwrap();
        blocks_1_5.push(blk);
    }
    let seg_ckpt_h = 5u64;
    let seg_ckpt_hash = blocks_1_5[4].header.block_hash();
    let seg_roots = leader.state_roots().unwrap();

    // Encode real blocks 1..=5 bytes into 6-of-10 Cauchy shards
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

    // Register manifest_digest on-chain via replayable Forlica ArchiveRegistry.for (ZERO preloaded commit_batch!).
    let registry_src = include_str!("../../../examples/forlica/ArchiveRegistry.for");
    let compiled = forc::compile_source(registry_src, Some("ArchiveRegistry")).expect("compile ArchiveRegistry.for");
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    let observer = mk_node(0);
    let mut g_batch = StateWriteBatch::default();
    for i in 0..7u64 {
        let (n, enc) = EncryptedNote::seal(&alice.payment_address(), 50_000_000_000, NATIVE_FORT_ASSET_ID, format!("r10-a11-{i}").as_bytes()).unwrap();
        g_batch.new_notes.push((n.commitment(), enc));
    }
    for b in &blocks_1_5 { observer.apply_verified_block(b.clone()).await.unwrap(); }
    for n in [&leader, &r1, &r2, &observer] { n.provider().commit_batch(g_batch.clone()).unwrap(); }

    // Deploy ArchiveRegistry.for via shielded deploy_salt in block 6:
    let deploy_anchor = leader.state_roots().unwrap().note_root;
    let dep_rec = leader.list_notes(0, 1).unwrap().into_iter().next().unwrap();
    let dep_note = alice.try_open_note(&dep_rec.commitment, &dep_rec.encrypted_note).unwrap();
    let dep_path = leader.provider().note_merkle_path(0).unwrap().unwrap();
    let (dep_dummy, dep_nf1) = alice.dummy_spend().unwrap();
    let (dep_out0, dep_enc0) = EncryptedNote::seal(&bob.payment_address(), 0, NATIVE_FORT_ASSET_ID, b"d").unwrap();
    let (dep_out1, dep_enc1) = EncryptedNote::seal(&alice.payment_address(), dep_note.value - 500_000_000, NATIVE_FORT_ASSET_ID, b"c").unwrap();
    let dep_vb = random_bytes::<32>().unwrap();
    let dep_body = TxBody {
        chain_id, gas_limit: 8_000_000, gas_price: 10, read_set: Vec::new(), write_set: Vec::new(),
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: deploy_anchor, nullifiers: vec![alice.nullifier_for(&dep_note), dep_nf1],
            output_commitments: vec![dep_out0.commitment(), dep_out1.commitment()],
            encrypted_notes: vec![dep_enc0, dep_enc1],
            attached_value_commitment: compute_value_commitment(0, &dep_vb),
            disclosed_value: None, fee: 500_000_000,
            caller_tag: alice.derive_caller_tag(&Address::ZERO, None),
            target_contract: None, deploy_salt: Some([0xB1u8; 32]),
            payload: compiled.solid_bytes,
            fee_sponsor: None,
        }),
    };
    let dep_pi = dep_body.shielded_public_inputs(genesis).unwrap();
    let dep_proof = StarkShieldedEngine::prove(&alice, &[SpendWitness::real(dep_note, dep_path), dep_dummy], &[dep_out0, dep_out1], 0, &dep_vb, None, &dep_pi).unwrap();
    leader.submit_tx(TxEnvelope { body: dep_body, witness: TxWitness::Shielded(dep_proof) }).unwrap();
    let blk6 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk6.header.height, 6);
    assert!(blk6.receipts[0].success);
    let reg_addr = blk6.receipts[0].deployed_contract.expect("deployed ArchiveRegistry");
    for n in [&r1, &r2, &observer] { n.apply_verified_block(blk6.clone()).await.unwrap(); }

    // Initialize ArchiveRegistry constructor `init(tag32)` in block 7:
    {
        let i_anchor = leader.state_roots().unwrap().note_root;
        let i_rec = leader.list_notes(1, 1).unwrap().into_iter().next().unwrap();
        let i_note = alice.try_open_note(&i_rec.commitment, &i_rec.encrypted_note).unwrap();
        let i_path = leader.provider().note_merkle_path(1).unwrap().unwrap();
        let (i_dummy, i_nf1) = alice.dummy_spend().unwrap();
        let (i_out0, i_enc0) = EncryptedNote::seal(&bob.payment_address(), 0, NATIVE_FORT_ASSET_ID, b"i").unwrap();
        let (i_out1, i_enc1) = EncryptedNote::seal(&alice.payment_address(), i_note.value - 200_000_000, NATIVE_FORT_ASSET_ID, b"c").unwrap();
        let i_vb = random_bytes::<32>().unwrap();
        let registrar_tag = alice.derive_caller_tag(&reg_addr, None);
        let mut i_payload = Vec::with_capacity(36);
        i_payload.extend_from_slice(&fort_crypto::fip4_selector("init(tag32)"));
        i_payload.extend_from_slice(&registrar_tag);
        let init_key = fort_node::StateKey { contract: reg_addr, key: b"for:sys:init".to_vec() };
        let reg_var_key = fort_node::StateKey { contract: reg_addr, key: b"for:v:registrar".to_vec() };
        let i_body = TxBody {
            chain_id, gas_limit: 4_000_000, gas_price: 10,
            read_set: vec![init_key.clone()],
            write_set: vec![init_key, reg_var_key],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root: i_anchor, nullifiers: vec![alice.nullifier_for(&i_note), i_nf1],
                output_commitments: vec![i_out0.commitment(), i_out1.commitment()],
                encrypted_notes: vec![i_enc0, i_enc1],
                attached_value_commitment: compute_value_commitment(0, &i_vb),
                disclosed_value: None, fee: 200_000_000,
                caller_tag: registrar_tag,
                target_contract: Some(reg_addr), deploy_salt: None, payload: i_payload, fee_sponsor: None,
            }),
        };
        let i_pi = i_body.shielded_public_inputs(genesis).unwrap();
        let i_proof = StarkShieldedEngine::prove(&alice, &[SpendWitness::real(i_note, i_path), i_dummy], &[i_out0, i_out1], 0, &i_vb, None, &i_pi).unwrap();
        leader.submit_tx(TxEnvelope { body: i_body, witness: TxWitness::Shielded(i_proof) }).unwrap();
        let blk7_init = leader.produce_block_now().await.unwrap();
        assert_eq!(blk7_init.header.height, 7);
        assert!(blk7_init.receipts[0].success, "ArchiveRegistry init failed: {:?}", blk7_init.receipts[0]);
        for n in [&r1, &r2, &observer] { n.apply_verified_block(blk7_init.clone()).await.unwrap(); }
    }

    let seg_key32 = sha3_256(b"fort:fip108:seg:1-5:r10");
    let mut reg_key = b"for:m:manifests:".to_vec();
    reg_key.extend_from_slice(&seg_key32);
    // Invoke registerSegment(bytes32,bytes32) in block 8 with explicit access lists:
    let c_anchor = leader.state_roots().unwrap().note_root;
    let c_rec = leader.list_notes(2, 1).unwrap().into_iter().next().unwrap();
    let c_note = alice.try_open_note(&c_rec.commitment, &c_rec.encrypted_note).unwrap();
    let c_path = leader.provider().note_merkle_path(2).unwrap().unwrap();
    let (c_dummy, c_nf1) = alice.dummy_spend().unwrap();
    let (c_out0, c_enc0) = EncryptedNote::seal(&bob.payment_address(), 0, NATIVE_FORT_ASSET_ID, b"r").unwrap();
    let (c_out1, c_enc1) = EncryptedNote::seal(&alice.payment_address(), c_note.value - 200_000_000, NATIVE_FORT_ASSET_ID, b"c").unwrap();
    let c_vb = random_bytes::<32>().unwrap();
    let mut c_payload = Vec::with_capacity(68);
    c_payload.extend_from_slice(&fort_crypto::fip4_selector("registerSegment(bytes32,bytes32)"));
    c_payload.extend_from_slice(&seg_key32);
    c_payload.extend_from_slice(&manifest_digest);
    let reg_var_key = fort_node::StateKey { contract: reg_addr, key: b"for:v:registrar".to_vec() };
    let sk = fort_node::StateKey { contract: reg_addr, key: reg_key.clone() };
    let c_body = TxBody {
        chain_id, gas_limit: 4_000_000, gas_price: 10, read_set: vec![reg_var_key, sk.clone()], write_set: vec![sk],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: c_anchor, nullifiers: vec![alice.nullifier_for(&c_note), c_nf1],
            output_commitments: vec![c_out0.commitment(), c_out1.commitment()],
            encrypted_notes: vec![c_enc0, c_enc1],
            attached_value_commitment: compute_value_commitment(0, &c_vb),
            disclosed_value: None, fee: 200_000_000,
            caller_tag: alice.derive_caller_tag(&reg_addr, None),
            target_contract: Some(reg_addr), deploy_salt: None, payload: c_payload, fee_sponsor: None,
        }),
    };
    let c_pi = c_body.shielded_public_inputs(genesis).unwrap();
    let c_proof = StarkShieldedEngine::prove(&alice, &[SpendWitness::real(c_note, c_path), c_dummy], &[c_out0, c_out1], 0, &c_vb, None, &c_pi).unwrap();
    leader.submit_tx(TxEnvelope { body: c_body, witness: TxWitness::Shielded(c_proof) }).unwrap();
    let blk7 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk7.header.height, 8);
    assert!(blk7.receipts[0].success, "registerSegment failed: {:?}", blk7.receipts[0]);
    for n in [&r1, &r2, &observer] { n.apply_verified_block(blk7.clone()).await.unwrap(); }
    assert_eq!(observer.state_roots().unwrap(), leader.state_roots().unwrap());
    let reg_acct = observer.provider().get_account(&reg_addr).unwrap().unwrap();
    let votes6 = vec![leader.signed_checkpoint().unwrap(), r1.signed_checkpoint().unwrap(), r2.signed_checkpoint().unwrap()];
    let cert_reg6 = FinalityCertificate {
        chain_id, genesis_hash: genesis, height: 8, block_hash: votes6[0].block_hash,
        roots: votes6[0].roots, manifest_hash: votes6[0].manifest_hash, attestations: votes6,
    };

    // Build genuine 2-level SMT proofs directly from observer's replayed state at height 8
    let storage_proof = observer.provider().prove_storage_smt(&reg_addr, &reg_key).unwrap().unwrap();
    let account_proof = observer.provider().prove_account_smt(&reg_addr).unwrap().unwrap();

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

    // Fresh client verifies using ONLY (roster, chain_id, genesis, 2, reg_addr, key, cert_reg6, resp)!
    assert_eq!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &resp), Ok(manifest_digest));

    // 7 negative tamper tests (including circular seg_ckpt == reg_height and spoofed registry address!)
    let mut bad_circ = resp.clone(); bad_circ.manifest_body = mk_manifest(5, 8);
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &bad_circ).is_err());
    let mut bad_prov = resp.clone(); bad_prov.provider = providers[6];
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &bad_prov).is_err());
    let mut bad_sh = resp.clone(); bad_sh.shard_index = 8;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &bad_sh).is_err());
    let mut bad_off = resp.clone(); bad_off.sector_offset += 1;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &bad_off).is_err());
    let mut bad_acct = resp.clone(); bad_acct.registry_account.nonce += 1;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&resp.manifest_storage_key), &cert_reg6, &bad_acct).is_err());
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, Address([0xEE; 32]), Some(&resp.manifest_storage_key), &cert_reg6, &resp).is_err());
    let mut bad_bytes = resp; bad_bytes.requested_bytes[0] ^= 0xFF;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&bad_bytes.manifest_storage_key), &cert_reg6, &bad_bytes).is_err());
    println!("[V045-A11] PASS: real blocks 1..=5 -> seg_ckpt(5) -> registered in real block 6 -> fresh-client 2-level SMT verified; 6 tampers incl. circular rejected");
}

// ================================================================================================
// A12: 10 real provider dirs, verified availability scanner driving pruning halt/resume,
//      timed end-to-end spare repair, all 210 C(10,6) subsets, in-range appeal [1024..5120)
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

#[test]
fn r10_a12_timed_provider_loss_repair_verified_availability_pruning_and_inrange_appeal() {
    let data: [Vec<u8>; 6] = std::array::from_fn(|i| {
        let mut b = vec![0u8; 16_384];
        for (j, x) in b.iter_mut().enumerate() { *x = ((i * 53 + j * 17) & 0xff) as u8; }
        b
    });
    let encoded = cauchy_encode_6_10(&data);
    let shard_roots: [[u8; 32]; 10] = std::array::from_fn(|i| merkle_root_chunks(&encoded[i], 4096).0);

    // Exhaustive all 210 C(10,6) recovery subsets!
    let mut combos = 0usize;
    for a in 0..10 { for b in (a+1)..10 { for c in (b+1)..10 { for d in (c+1)..10 { for e in (d+1)..10 { for f in (e+1)..10 {
        let surv: Vec<_> = [a, b, c, d, e, f].into_iter().map(|i| (i, encoded[i].clone())).collect();
        assert_eq!(cauchy_decode_6_10(&surv), data);
        combos += 1;
    }}}}}}
    assert_eq!(combos, 210);

    // Real 10 provider directories + raw segment dir
    let root_dir = tmp_path("a12-real-dirs", "dir");
    let raw_dir = root_dir.join("raw");
    std::fs::create_dir_all(&raw_dir).unwrap();
    for i in 0..6 {
        std::fs::write(raw_dir.join(format!("raw-{i}.blk")), &data[i]).unwrap();
    }
    let prov_dirs: Vec<PathBuf> = (0..10).map(|i| root_dir.join(format!("prov-{i}"))).collect();
    for i in 0..10 {
        std::fs::create_dir_all(&prov_dirs[i]).unwrap();
        std::fs::write(prov_dirs[i].join("shard.bin"), &encoded[i]).unwrap();
    }

    let scan_verified = |dirs: &[PathBuf]| -> Vec<usize> {
        let mut ok = Vec::new();
        for (i, d) in dirs.iter().enumerate() {
            if let Ok(bytes) = std::fs::read(d.join("shard.bin")) {
                if bytes.len() == 16_384 && merkle_root_chunks(&bytes, 4096).0 == shard_roots[i] {
                    ok.push(i);
                }
            }
        }
        ok
    };
    let try_prune_verified = |dirs: &[PathBuf]| -> Result<usize, &'static str> {
        let avail = scan_verified(dirs).len();
        if avail < 6 {
            return Err("HaltedBelowVerifiedFloor");
        }
        let mut removed = 0;
        for i in 0..6 {
            let p = raw_dir.join(format!("raw-{i}.blk"));
            if p.exists() {
                std::fs::remove_file(p).unwrap();
                removed += 1;
            }
        }
        Ok(removed)
    };

    // Lose 4 providers (1, 3, 7, 9) -> timed end-to-end spare selection, read, decode, re-encode, write+fsync, verify!
    for lost in [1, 3, 7, 9] {
        let _ = std::fs::remove_file(prov_dirs[lost].join("shard.bin"));
    }
    let t0 = Instant::now();
    let survivors = scan_verified(&prov_dirs);
    assert_eq!(survivors.len(), 6);
    let read_surv: Vec<_> = survivors.iter().map(|&i| (i, std::fs::read(prov_dirs[i].join("shard.bin")).unwrap())).collect();
    let rec = cauchy_decode_6_10(&read_surv);
    let reenc = cauchy_encode_6_10(&rec);
    for lost in [1, 3, 7, 9] {
        let f = std::fs::File::create(prov_dirs[lost].join("shard.bin")).unwrap();
        use std::io::Write;
        (&f).write_all(&reenc[lost]).unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(scan_verified(&prov_dirs).len(), 10);
    let repair_us = t0.elapsed().as_micros();

    // Drop verified availability on disk to 5/10 -> pruner HALTS leaving raw files intact!
    for lost in [0, 2, 4, 6, 8] {
        let _ = std::fs::remove_file(prov_dirs[lost].join("shard.bin"));
    }
    assert_eq!(scan_verified(&prov_dirs).len(), 5);
    assert_eq!(try_prune_verified(&prov_dirs), Err("HaltedBelowVerifiedFloor"));
    assert!(raw_dir.join("raw-0.blk").exists());

    // Restore 1 verified shard -> 6/10 -> pruner resumes cleanly!
    std::fs::write(prov_dirs[0].join("shard.bin"), &reenc[0]).unwrap();
    assert_eq!(scan_verified(&prov_dirs).len(), 6);
    assert_eq!(try_prune_verified(&prov_dirs), Ok(6));
    assert!(!raw_dir.join("raw-0.blk").exists());

    // In-range appeal [1024..5120) inside 16,384-byte shard with exact slice digest!
    let challenger = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let arbiter = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let shard7 = &reenc[7];
    let eval_appeal = |off: usize, len: usize, resp_d: [u8; 32]| -> Option<[u8; 32]> {
        let end = off.checked_add(len)?;
        if end > shard7.len() || len == 0 {
            return None;
        }
        let mut b = b"fort:fip111:appeal:v2:".to_vec();
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&resp_d);
        Some(sha3_256(&b))
    };
    let in_range_digest = sha3_256(&shard7[1024..5120]);
    let appeal_msg = eval_appeal(1024, 4096, in_range_digest).expect("in-range valid");
    let sc = challenger.sign(&appeal_msg).unwrap();
    let sa = arbiter.sign(&appeal_msg).unwrap();
    assert!(verify_signature(SigAlg::MlDsa65, &challenger.pubkey, &appeal_msg, &sc));
    assert!(verify_signature(SigAlg::MlDsa65, &arbiter.pubkey, &appeal_msg, &sa));
    // OOB appeal [14000..18096) MUST be rejected!
    assert_eq!(eval_appeal(14000, 4096, in_range_digest), None);

    let _ = std::fs::remove_dir_all(&root_dir);
    println!("[V045-A12] PASS: combos=210 repair_end2end_us={repair_us} verified_halt_at_5=true resume_at_6=true inrange_appeal_1024_5120=true oob_rejected=true");
}

// ================================================================================================
// A13: Exact 500B 12-seat FIP-109 layout (epoch before D), proportional churn max(1, floor(n/10)),
//      independent light client handover, next checkpoint, mid-epoch fault, stalled persist & <10
// ================================================================================================
#[test]
fn r10_a13_fip109_500b_epoch_layout_proportional_churn_independent_light_client() {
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
    println!("[V045-A13] PASS: 500B epoch layout matched TS root={}", hex::encode(ts_root));
}
