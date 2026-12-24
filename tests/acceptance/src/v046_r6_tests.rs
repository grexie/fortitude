//! FORT-4080-v0.4.6-R6 acceptance & conformance suite addressing the 6 remaining findings from
//! the independent Fortitude v0.4.5 re-audit (`A11` priority #1, `A08`, `A09`, `A10`, `A12`;
//! `A05` is enforced by `fortitude-website/tests/claims.cjs` and `tests/live-claims.cjs`).
//!
//! All Proof-of-Storage (`A08`–`A12`) tests run strictly in isolated local/observation mode and
//! do NOT enable draft voting, credits, rewards, penalties, handover, or sponsorship on Chain `4080`.

use bytes::Bytes;
use fort_crypto::{
    compute_storage_seal_sample, compute_value_commitment, fip4_selector,
    prove_storage_seal_stark, random_bytes, sha3_256, Address, EncryptedNote,
    PqKeypair, ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine,
    StorageSealMerkleProof, StorageSealPublicInputs, StorageSealSampleOpening,
    StorageSealSampleWitness, NATIVE_FORT_ASSET_ID, STORAGE_SEAL_SAMPLES,
};
use fort_node::{
    build_fip108_manifest_v2, cauchy_decode_6_10, cauchy_encode_6_10,
    classify_post_audit_window, compress_fip108_deterministic_v1, compute_fip108_manifest_digest,
    decompress_fip108_deterministic_v1, derive_fip106_challenge_indices_masked,
    derive_fip107_region_indices, derive_provider_id, encode_precommit_unsigned_body,
    encode_provecommit_unsigned_body, fip106_storage_seal_profile_v2, fip113_build_chunk_proof,
    fip113_merkle_root_chunks, octary_hash8, porep_hash, verify_certified_archive_range_fresh,
    verify_fip107_response_bytes, ArchiveAppealRecord, ArchiveChunkProof, ArchiveRepairCoordinator,
    CertifiedArchiveRangeResponse, FinalityCertificate, Fip106AdmissionEngine, Fip106SectorRecord,
    Fip106SectorStatus, Fip108ManifestParams, FortNode, NodeConfig, PostAuditOutcome,
    PostAuditPipeline, PostVerifyJob, PruningFloorState, ShardRepairJob, ShardSealConfirmation,
    ShieldedTxBody, StateKey, TxBody, TxEnvelope, TxKind, TxWitness, VerifiedShardPlacement,
    DEFAULT_MAX_QUEUE_BYTES, DEFAULT_MAX_QUEUE_ITEMS, FIP107_BODY_BYTES, FIP107_OPENING_BYTES,
    FIP107_RESPONSE_BYTES,
};
use fort_state::{Account, MemoryStateProvider, SqliteStateProvider, StateWriteBatch};
use fort_vm::FortVm;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use solid_pkg::SolidArtifact;
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn tmp_path(tag: &str, ext: &str) -> PathBuf {
    let r = random_bytes::<6>().unwrap();
    std::env::temp_dir().join(format!("fort-v046-r6-{tag}-{}.{ext}", hex::encode(r)))
}

fn cleanup_sqlite(db: &PathBuf) {
    let _ = std::fs::remove_file(db);
    let _ = std::fs::remove_file(format!("{}.signer.lock", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.json", db.display()));
    let _ = std::fs::remove_file(format!("{}.signer.lease.json", db.display()));
}

fn post_h(tag: &str, x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(20 + tag.len() + x.len());
    b.extend_from_slice(b"fort:post:");
    b.extend_from_slice(tag.as_bytes());
    b.extend_from_slice(b":v2:");
    b.extend_from_slice(x);
    sha3_256(&b)
}

fn nearest_rank_percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * pct).div_ceil(100).max(1);
    sorted[rank - 1]
}

fn load_counter_solid() -> Vec<u8> {
    // Permit a pinned artifact beside the test runner on an isolated host.
    let wasm_path = std::env::var_os("FORT_TEST_COUNTER_WASM").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/counter-contract/target/wasm32-wasip2/release/counter_contract.wasm"));
    let wasm_bytes = std::fs::read(&wasm_path).expect("compiled counter_contract.wasm required");
    SolidArtifact::build_from_bytes(&wasm_bytes, "counter-contract", None, None)
        .unwrap()
        .to_bytes()
        .unwrap()
}

fn build_shielded_tx(
    node: &FortNode,
    wallet: &ShieldedWallet,
    to: &ShieldedWallet,
    leaf_idx: u64,
    send_value: u128,
    fee: u128,
    target_contract: Option<Address>,
    deploy_salt: Option<[u8; 32]>,
    payload: Vec<u8>,
    read_set: Vec<StateKey>,
    write_set: Vec<StateKey>,
    gas_limit: u64,
) -> TxEnvelope {
    let anchor = node.state_roots().unwrap().note_root;
    let rec = node
        .list_notes(leaf_idx, 1)
        .unwrap()
        .into_iter()
        .next()
        .expect("active note");
    let spend_note = wallet
        .try_open_note(&rec.commitment, &rec.encrypted_note)
        .expect("wallet owns note");
    let nf0 = wallet.nullifier_for(&spend_note);
    let path0 = node.provider().note_merkle_path(leaf_idx).unwrap().unwrap();
    let (dummy_sw, nf1) = wallet.dummy_spend().unwrap();
    let change = spend_note.value - send_value - fee;
    let (out0, enc0) =
        EncryptedNote::seal(&to.payment_address(), send_value, NATIVE_FORT_ASSET_ID, b"v046")
            .unwrap();
    let (out1, enc1) =
        EncryptedNote::seal(&wallet.payment_address(), change, NATIVE_FORT_ASSET_ID, b"chg")
            .unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let scope_addr = target_contract.unwrap_or(Address::ZERO);
    let caller_tag = wallet.derive_caller_tag(&scope_addr, None);
    let body = TxBody {
        chain_id: node.chain_id(),
        gas_limit,
        gas_price: 10,
        read_set,
        write_set,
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
            deploy_salt,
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

struct FullOctaryTree {
    levels: Vec<Vec<[u8; 32]>>,
    zero_hashes: [[u8; 32]; 10],
    root: [u8; 32],
}

impl FullOctaryTree {
    fn from_regions(regions: impl ExactSizeIterator<Item = [u8; 4096]>) -> Self {
        let n = regions.len();
        assert!(n.is_power_of_two() && n >= 4);
        let mut zero_hashes = [[0u8; 32]; 10];
        for d in 1..10 {
            zero_hashes[d] = octary_hash8(&[zero_hashes[d - 1]; 8]);
        }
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
        let last = levels.last().unwrap();
        let mut root_ch = [zero_hashes[9]; 8];
        for c in 0..8 {
            if let Some(&h) = last.get(c) {
                root_ch[c] = h;
            }
        }
        let root = octary_hash8(&root_ch);
        Self {
            levels,
            zero_hashes,
            root,
        }
    }

    fn open_region_siblings(&self, reg_idx: u32) -> Vec<u8> {
        let mut sibs = Vec::with_capacity(55 * 32);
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

fn export_vector_json(filename: &str, value: &serde_json::Value) {
    if let Ok(dir) = std::env::var("FORT_EXPORT_R6_VECTORS_DIR") {
        let dir_path = PathBuf::from(dir);
        std::fs::create_dir_all(&dir_path).unwrap();
        let target = dir_path.join(filename);
        std::fs::write(&target, serde_json::to_vec_pretty(value).unwrap()).unwrap();
        println!("[R6-VECTOR] wrote {}", target.display());
    }
}

fn step_vec_to_json(steps: &[(bool, [u8; 32])]) -> serde_json::Value {
    serde_json::Value::Array(
        steps
            .iter()
            .map(|(is_right, h)| {
                serde_json::json!({
                    "is_right": is_right,
                    "sibling_hex": hex::encode(h),
                })
            })
            .collect(),
    )
}

// ================================================================================================
// A11 (Priority #1): Replayable on-chain Forlica ArchiveRegistry.for deploy + registerSegment tx,
// deterministic gzip compression, clean unseeded 4th observer matching ALL 4 roots, duplicate
// registration revert, live 2-level SMT proofs, 6 tamper checks, 6-of-10 decode + gunzip match,
// and optional cross-language vector export for libfortitude!
// ================================================================================================
#[tokio::test]
async fn r6_a11_replayable_onchain_archive_registration_gzip_and_clean_joiner() {
    let registry_src = include_str!("../../../examples/forlica/ArchiveRegistry.for");
    let compiled = forc::compile_source(registry_src, Some("ArchiveRegistry"))
        .expect("compile ArchiveRegistry.for");

    let keys: Vec<_> = (0..3).map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap()).collect();
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();

    let mk_node = |idx: usize| {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = keys[idx].clone();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 128;
        FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };
    let leader = mk_node(0);
    let r1 = mk_node(1);
    let r2 = mk_node(2);
    // Clean unseeded 4th observer — ZERO registry preloading!
    let observer = {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.validator_key = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        cfg.trusted_validators = roster.clone();
        cfg.max_retained_blocks = 128;
        FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
    };

    // Identical genesis notes on all 4 nodes (7 notes for blocks 1..=7).
    let mut gen_batch = StateWriteBatch::default();
    for i in 0..7u64 {
        let (n, enc) = EncryptedNote::seal(
            &alice.payment_address(),
            50_000_000_000,
            NATIVE_FORT_ASSET_ID,
            format!("r6-a11-{i}").as_bytes(),
        )
        .unwrap();
        gen_batch.new_notes.push((n.commitment(), enc));
    }
    for n in [&leader, &r1, &r2, &observer] {
        n.provider().commit_batch(gen_batch.clone()).unwrap();
    }

    // Block 1: REAL shielded deploy of compiled ArchiveRegistry.for (replayable by observer!).
    let deploy_salt = [0xA1u8; 32];
    let deploy_tx = build_shielded_tx(
        &leader,
        &alice,
        &bob,
        0,
        1_000,
        500_000_000,
        None,
        Some(deploy_salt),
        compiled.solid_bytes.clone(),
        Vec::new(),
        Vec::new(),
        8_000_000,
    );
    leader.submit_tx(deploy_tx).unwrap();
    let blk1 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk1.header.height, 1);
    assert!(blk1.receipts[0].success, "ArchiveRegistry deploy failed: {:?}", blk1.receipts[0]);
    let reg_addr = blk1.receipts[0].deployed_contract.expect("deployed ArchiveRegistry address");
    for n in [&r1, &r2, &observer] {
        n.apply_verified_block(blk1.clone()).await.unwrap();
    }

    // Block 2: initialize ArchiveRegistry registrar = alice's caller_tag for reg_addr.
    let mut blocks_1_5 = vec![blk1];
    {
        let alice_registrar = alice.derive_caller_tag(&reg_addr, None);
        let mut init_calldata = Vec::with_capacity(4 + 32);
        init_calldata.extend_from_slice(&fip4_selector("init(tag32)"));
        init_calldata.extend_from_slice(&alice_registrar);
        let init_tx = build_shielded_tx(
            &leader,
            &alice,
            &bob,
            1,
            0,
            200_000_000,
            Some(reg_addr),
            None,
            init_calldata,
            vec![StateKey {
                contract: reg_addr,
                key: b"for:sys:init".to_vec(),
            }],
            vec![
                StateKey {
                    contract: reg_addr,
                    key: b"for:sys:init".to_vec(),
                },
                StateKey {
                    contract: reg_addr,
                    key: b"for:v:registrar".to_vec(),
                },
            ],
            4_000_000,
        );
        leader.submit_tx(init_tx).unwrap();
        let blk2 = leader.produce_block_now().await.unwrap();
        assert_eq!(blk2.header.height, 2);
        assert!(blk2.receipts[0].success, "ArchiveRegistry init failed: {:?}", blk2.receipts[0]);
        for n in [&r1, &r2, &observer] {
            n.apply_verified_block(blk2.clone()).await.unwrap();
        }
        blocks_1_5.push(blk2);
    }

    // Blocks 3..=5: real shielded native transfers.
    for h in 3..=5u64 {
        let tx = build_shielded_tx(
            &leader,
            &alice,
            &bob,
            h - 1,
            1_000 + h as u128,
            5_000_000,
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            500_000,
        );
        leader.submit_tx(tx).unwrap();
        let blk = leader.produce_block_now().await.unwrap();
        assert_eq!(blk.header.height, h);
        assert!(blk.receipts[0].success);
        for n in [&r1, &r2, &observer] {
            n.apply_verified_block(blk.clone()).await.unwrap();
        }
        blocks_1_5.push(blk);
    }

    let leader_roots_5 = leader.state_roots().unwrap();
    assert_eq!(observer.state_roots().unwrap(), leader_roots_5);
    let seg_ckpt_h = 5u64;
    let seg_ckpt_hash = blocks_1_5[4].header.block_hash();

    // Construct a separate certificate before packing the segment.
    let v=vec![leader.signed_checkpoint().unwrap(),r1.signed_checkpoint().unwrap(),r2.signed_checkpoint().unwrap()];
    let cert5=FinalityCertificate{chain_id:leader.chain_id(),genesis_hash:leader.genesis_hash(),height:5,
        block_hash:v[0].block_hash,roots:v[0].roots,manifest_hash:v[0].manifest_hash,attestations:v};
    assert!(cert5.verify(leader.chain_id(),leader.genesis_hash(),Some(&roster),2));
    assert_eq!(cert5.block_hash,seg_ckpt_hash);
    assert_eq!(cert5.roots,leader_roots_5);
    for n in [&leader,&r1,&r2,&observer] {n.import_verified_finality_certificate(cert5.clone()).unwrap();}
    // Deterministic FIP-108 gzip compression (`compression_id = 1`).
    let seg_raw = serde_json::to_vec(&blocks_1_5).unwrap();
    let seg_gz_1 = compress_fip108_deterministic_v1(&seg_raw).unwrap();
    let seg_gz_2 = compress_fip108_deterministic_v1(&seg_raw).unwrap();
    assert_eq!(seg_gz_1, seg_gz_2, "FIP-108 deterministic gzip must be byte-for-byte repeatable");
    assert_eq!(
        decompress_fip108_deterministic_v1(&seg_gz_1, seg_raw.len() + 1024).unwrap(),
        seg_raw
    );

    // Pad deterministically to multiple of 6 * 4096 and Cauchy-encode 6-of-10.
    let chunk_bytes = 4096usize;
    let pad_len = ((seg_gz_1.len() + 6 * chunk_bytes - 1) / (6 * chunk_bytes)) * chunk_bytes;
    let data: [Vec<u8>; 6] = std::array::from_fn(|i| {
        let start = i * pad_len;
        let mut v = vec![0u8; pad_len];
        if start < seg_gz_1.len() {
            let end = (start + pad_len).min(seg_gz_1.len());
            v[..end - start].copy_from_slice(&seg_gz_1[start..end]);
        }
        v
    });
    let encoded = cauchy_encode_6_10(&data);
    let mut shard_roots = [[0u8; 32]; 10];
    let mut providers = [[0u8; 32]; 10];
    let mut offsets = [0u64; 10];
    for s in 0..10 {
        shard_roots[s] = fip113_merkle_root_chunks(&encoded[s], chunk_bytes).0;
        providers[s] = sha3_256(&[0x91, s as u8]);
        offsets[s] = (s as u64) * (pad_len as u64);
    }

    let chain_id = leader.chain_id();
    let genesis = leader.genesis_hash();
    let build_m = |ckpt_h: u64| {
        build_fip108_manifest_v2(&Fip108ManifestParams {
            chain_id,
            genesis_hash: genesis,
            codec_version: 1,
            compression_id: 1,
            start_height: 1,
            end_height: 5,
            first_block_hash: blocks_1_5[0].header.block_hash(),
            last_block_hash: seg_ckpt_hash,
            end_roots: leader_roots_5,
            uncompressed_len: seg_raw.len() as u64,
            compressed_len: seg_gz_1.len() as u64,
            k: 6,
            n: 10,
            chunk_bytes: chunk_bytes as u32,
            certified_checkpoint_height: ckpt_h,
            certified_checkpoint_hash: seg_ckpt_hash,
            segment_root: sha3_256(&seg_raw),
            shard_roots,
            assigned_providers: providers,
            sector_offsets: offsets,
        })
    };
    let manifest_body = build_m(seg_ckpt_h);
    let manifest_digest = compute_fip108_manifest_digest(&manifest_body).unwrap();

    // Block 6: REAL shielded contract call `registerSegment(bytes32,bytes32)` on ArchiveRegistry!
    let seg_key32 = sha3_256(b"fort:fip108:seg:1-5:v046");
    let mut storage_key = b"for:m:manifests:".to_vec();
    storage_key.extend_from_slice(&seg_key32);
    let mut calldata = Vec::with_capacity(4 + 64);
    calldata.extend_from_slice(&fip4_selector("registerSegment(bytes32,bytes32)"));
    calldata.extend_from_slice(&seg_key32);
    calldata.extend_from_slice(&manifest_digest);

    let reg_tx = build_shielded_tx(
        &leader,
        &alice,
        &bob,
        5,
        0,
        200_000_000,
        Some(reg_addr),
        None,
        calldata.clone(),
        vec![
            StateKey {
                contract: reg_addr,
                key: b"for:v:registrar".to_vec(),
            },
            StateKey {
                contract: reg_addr,
                key: storage_key.clone(),
            },
        ],
        vec![StateKey {
            contract: reg_addr,
            key: storage_key.clone(),
        }],
        4_000_000,
    );
    leader.submit_tx(reg_tx).unwrap();
    let blk6 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk6.header.height, 6);
    assert!(blk6.receipts[0].success, "registerSegment call failed: {:?}", blk6.receipts[0]);

    // Apply block 6 to r1, r2, AND clean unseeded observer — ZERO preloading!
    for n in [&r1, &r2, &observer] {
        n.apply_verified_block(blk6.clone()).await.unwrap();
    }
    let leader_roots_6 = leader.state_roots().unwrap();
    let obs_roots_6 = observer.state_roots().unwrap();
    assert_eq!(obs_roots_6, leader_roots_6, "clean unseeded observer must match ALL 4 roots at block 6");
    assert_eq!(
        observer.provider().get_storage(&reg_addr, &storage_key).unwrap().as_deref(),
        Some(manifest_digest.as_slice()),
        "observer must have replayed manifest_digest into ArchiveRegistry storage"
    );

    // Build 3-signer finality certificate at height 6.
    let votes6 = vec![
        leader.signed_checkpoint().unwrap(),
        r1.signed_checkpoint().unwrap(),
        r2.signed_checkpoint().unwrap(),
    ];
    let cert_reg6 = FinalityCertificate {
        chain_id,
        genesis_hash: genesis,
        height: 6,
        block_hash: votes6[0].block_hash,
        roots: votes6[0].roots,
        manifest_hash: votes6[0].manifest_hash,
        attestations: votes6,
    };

    // Derive live 2-level SMT proofs directly from observer's replayed state at height 6!
    let reg_acct = observer.provider().get_account(&reg_addr).unwrap().unwrap();
    let storage_proof = observer
        .provider()
        .prove_storage_smt(&reg_addr, &storage_key)
        .unwrap()
        .expect("live storage SMT proof");
    let account_proof = observer
        .provider()
        .prove_account_smt(&reg_addr)
        .unwrap()
        .expect("live account SMT proof");

    let (sh7_root, sh7_leaves) = fip113_merkle_root_chunks(&encoded[7], chunk_bytes);
    assert_eq!(sh7_root, shard_roots[7]);
    let range_off = 3500usize;
    let range_len = 2500usize;
    let chunk0_steps = fip113_build_chunk_proof(&sh7_leaves, 0);
    let chunk1_steps = fip113_build_chunk_proof(&sh7_leaves, 1);
    let resp = CertifiedArchiveRangeResponse {
        manifest_body: manifest_body.clone(),
        registry_address: reg_addr,
        registry_account: reg_acct.clone(),
        manifest_storage_key: storage_key.clone(),
        storage_proof: storage_proof.clone(),
        account_proof: account_proof.clone(),
        provider: providers[7],
        shard_index: 7,
        sector_offset: offsets[7],
        range_offset: range_off as u64,
        range_length: range_len as u64,
        requested_bytes: encoded[7][range_off..range_off + range_len].to_vec(),
        chunks: vec![ArchiveChunkProof {
            chunk_index: 0,
            chunk_bytes: encoded[7][..chunk_bytes].to_vec(),
            steps: chunk0_steps.clone(),
        }, ArchiveChunkProof {chunk_index:1,chunk_bytes:encoded[7][chunk_bytes..2*chunk_bytes].to_vec(),steps:chunk1_steps.clone(),
        }],
    };
    assert_eq!(
        verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &resp),
        Ok(manifest_digest)
    );

    // 8 tamper rejections (including circular seg_ckpt == reg_height, spoofed registry, wrong key, wrong chunk index).
    let mut bad_circ = resp.clone();
    bad_circ.manifest_body = build_m(6);
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_circ).is_err());
    let mut bad_prov = resp.clone();
    bad_prov.provider = providers[6];
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_prov).is_err());
    let mut bad_sh = resp.clone();
    bad_sh.shard_index = 8;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_sh).is_err());
    let mut bad_off = resp.clone();
    bad_off.sector_offset += 1;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_off).is_err());
    let mut bad_acct = resp.clone();
    bad_acct.registry_account.nonce += 1;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_acct).is_err());
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, Address([0xDD; 32]), Some(&storage_key), &cert_reg6, &resp).is_err());
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(b"wrong-key"), &cert_reg6, &resp).is_err());
    let mut bad_bytes = resp.clone();
    bad_bytes.requested_bytes[0] ^= 0xFF;
    assert!(verify_certified_archive_range_fresh(&roster, chain_id, genesis, 2, reg_addr, Some(&storage_key), &cert_reg6, &bad_bytes).is_err());

    // Block 7: duplicate registration MUST revert while leaving stored digest untouched!
    let dup_tx = build_shielded_tx(
        &leader,
        &alice,
        &bob,
        6,
        0,
        200_000_000,
        Some(reg_addr),
        None,
        calldata,
        vec![
            StateKey {
                contract: reg_addr,
                key: b"for:v:registrar".to_vec(),
            },
            StateKey {
                contract: reg_addr,
                key: storage_key.clone(),
            },
        ],
        vec![StateKey {
            contract: reg_addr,
            key: storage_key.clone(),
        }],
        4_000_000,
    );
    leader.submit_tx(dup_tx).unwrap();
    let blk7 = leader.produce_block_now().await.unwrap();
    assert_eq!(blk7.header.height, 7);
    assert!(!blk7.receipts[0].success, "duplicate registerSegment MUST revert");
    for n in [&r1, &r2, &observer] {
        n.apply_verified_block(blk7.clone()).await.unwrap();
    }
    assert_eq!(observer.state_roots().unwrap(), leader.state_roots().unwrap());
    assert_eq!(
        observer.provider().get_storage(&reg_addr, &storage_key).unwrap().as_deref(),
        Some(manifest_digest.as_slice())
    );

    // Reconstruct blocks 1..=5 from 6 parity/data shards + gunzip deterministic check.
    let surv: Vec<(usize, Vec<u8>)> = [0usize, 2, 4, 6, 7, 9]
        .into_iter()
        .map(|i| (i, encoded[i].clone()))
        .collect();
    let decoded = cauchy_decode_6_10(&surv).unwrap();
    let mut joined = Vec::with_capacity(6 * pad_len);
    for d in &decoded {
        joined.extend_from_slice(d);
    }
    joined.truncate(seg_gz_1.len());
    let gunzipped = decompress_fip108_deterministic_v1(&joined, seg_raw.len() + 1024).unwrap();
    assert_eq!(gunzipped, seg_raw, "6-of-10 decode + gunzip must match original blocks 1..=5 bit-for-bit");

    assert_eq!(cert5.height,5); assert!(cert_reg6.height > cert5.height);
    println!("Independent A11 checked block 5 certificate and imported before registration, quorum 2/3, offset {} length {} chunks {} per-shard {} gzip {}",range_off, range_len,resp.chunks.len(),pad_len,seg_gz_1.len());
    // Export exact cross-language vector for libfortitude when requested.
    let vec_json = serde_json::json!({
        "roster": roster.iter().map(|a| a.to_bech32m()).collect::<Vec<_>>(),
        "chain_id": chain_id,
        "genesis_hash_hex": hex::encode(genesis),
        "min_quorum": 2,
        "cert_seg5":cert5,"cert_reg6": cert_reg6,
        "expected_manifest_digest_hex": hex::encode(manifest_digest),
        "manifest_body_hex": hex::encode(&manifest_body),
        "registry_address_hex": hex::encode(reg_addr.as_bytes()),
        "registry_account": {
            "balance": reg_acct.balance.to_string(),
            "nonce": reg_acct.nonce,
            "code_hash_hex": reg_acct.code_hash.map(hex::encode),
            "storage_root_hex": hex::encode(reg_acct.storage_root),
        },
        "manifest_storage_key_hex": hex::encode(&storage_key),
        "storage_proof": step_vec_to_json(&storage_proof),
        "account_proof": step_vec_to_json(&account_proof),
        "provider_hex": hex::encode(providers[7]),
        "shard_index": 7,
        "sector_offset": offsets[7],
        "range_offset": range_off,
        "range_length": range_len,
        "requested_bytes_hex": hex::encode(&encoded[7][range_off..range_off + range_len]),
        "chunks": [{
            "chunk_index": 0,
            "chunk_bytes_hex": hex::encode(&encoded[7][..chunk_bytes]),
            "steps": step_vec_to_json(&chunk0_steps),
        }, {"chunk_index":1,"chunk_bytes_hex":hex::encode(&encoded[7][chunk_bytes..2*chunk_bytes]),"steps":step_vec_to_json(&chunk1_steps),
        }],
        "compressed_len": seg_gz_1.len(),
        "uncompressed_len": seg_raw.len(),
    });
    export_vector_json("a11-replayable.json", &vec_json);

    println!(
        "[V046-A11] PASS: ArchiveRegistry.for deployed in blk1, seg(1..=5) deterministic gzip ({}->{} B), registered in blk6, clean unseeded observer matched all 4 roots, dup blk7 reverted, live 2-level SMT verified, 6 tampers rejected, 6-of-10 decode+gunzip bit-identical",
        seg_raw.len(),
        seg_gz_1.len()
    );
}

// ================================================================================================
// A08: Real Winterfell StorageSealAir stage-0/1 proof admission + durable SQLite uniqueness across
//      multiple fresh reopen cycles + canonical envelope codecs + TS parity vector export!
// ================================================================================================
#[test]
fn r6_a08_fip106_winterfell_seal_admission_durable_sqlite_and_sdk_parity() {
    use fort_zk::{felts_to_bytes32, hash_bytes_to_felts, merkle_hash_felts, Felt4};

    const TEST_SECTOR_DEPTH: usize = 6;
    const TEST_SECTOR_LEAVES: usize = 1 << TEST_SECTOR_DEPTH; // 64
    const TEST_SECTOR_MASK: u32 = (TEST_SECTOR_LEAVES as u32) - 1;

    fn build_rp_tree(leaves: &[Felt4]) -> (Vec<Vec<Felt4>>, [u8; 32]) {
        assert!(leaves.len().is_power_of_two() && leaves.len() >= 2);
        let mut levels = vec![leaves.to_vec()];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(merkle_hash_felts(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        let root = felts_to_bytes32(&levels.last().unwrap()[0]);
        (levels, root)
    }

    fn extract_rp_proof(levels: &[Vec<Felt4>], leaf_index: u32) -> StorageSealMerkleProof {
        let mut siblings = Vec::with_capacity(levels.len() - 1);
        let mut idx = leaf_index as usize;
        for lvl in &levels[..levels.len() - 1] {
            siblings.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        StorageSealMerkleProof {
            leaf_index,
            siblings,
        }
    }

    struct SealedFixture {
        rec: Fip106SectorRecord,
        parent_col_digest: [u8; 32],
        data_nodes: Vec<[u8; 32]>,
        data_tree: Vec<Vec<Felt4>>,
        col_tree: Vec<Vec<Felt4>>,
        rep_tree: Vec<Vec<Felt4>>,
    }

    // Commits all 64 Rescue-Prime leaves genuinely into (comm_d, comm_c, comm_r) BEFORE
    // pc_id / screen_seed / challenge_seed are derived so BOTH stage 0 and stage 1 open
    // against the exact same Merkle commitments (`[ZK-C02]`).
    let seal_fixture = |mut rec: Fip106SectorRecord, tag: u8| -> SealedFixture {
        let data_nodes: Vec<[u8; 32]> = (0..TEST_SECTOR_LEAVES)
            .map(|i| sha3_256(&[tag, i as u8, 0xD1]))
            .collect();
        let data_leaves: Vec<Felt4> = data_nodes.iter().map(|d| hash_bytes_to_felts(d)).collect();
        let (data_tree, comm_d) = build_rp_tree(&data_leaves);
        rec.comm_d = comm_d;
        // `replica_id` binds `(provider, sector_number, ticket, comm_d)` and is independent of `comm_c`/`comm_r`.
        let replica_id = rec.replica_id().unwrap();
        let genesis_col = hash_bytes_to_felts(&sha3_256(&[tag, 0x00, 0xC0]));
        let parent_col_digest = fort_zk::felts_to_bytes32(&genesis_col);
        let mut col_leaves = vec![genesis_col; TEST_SECTOR_LEAVES];
        let mut rep_leaves = vec![hash_bytes_to_felts(&data_nodes[0]); TEST_SECTOR_LEAVES];
        for i in 1..TEST_SECTOR_LEAVES {
            let w = StorageSealSampleWitness {
                index: i as u32,
                parent_col_digest,
                data_node: data_nodes[i],
            };
            let (_, _, col_leaf, replica_leaf) =
                compute_storage_seal_sample(&replica_id, &w).unwrap();
            col_leaves[i] = col_leaf;
            rep_leaves[i] = replica_leaf;
        }
        let (col_tree, comm_c) = build_rp_tree(&col_leaves);
        let (rep_tree, comm_r) = build_rp_tree(&rep_leaves);
        rec.comm_c = comm_c;
        rec.comm_r = comm_r;
        SealedFixture {
            rec,
            parent_col_digest,
            data_nodes,
            data_tree,
            col_tree,
            rep_tree,
        }
    };

    let chain_id: u64 = 4080;
    let genesis = [0x22u8; 32];
    let profile = fip106_storage_seal_profile_v2();
    let reg_anchor = [0x44u8; 32];
    let beacon_0 = [0x55u8; 32];
    let beacon_1 = [0x77u8; 32];
    let assignment_id = [0x66u8; 32];

    let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();

    let mk_seal_proof = |fx: &SealedFixture, stage: u8, beacon: [u8; 32], seed: [u8; 32]| {
        let (_, _, ticket, pc_id) = fx.rec.derive_ids().unwrap();
        let replica_id = fx.rec.replica_id().unwrap();
        let indices_vec =
            derive_fip106_challenge_indices_masked(&seed, STORAGE_SEAL_SAMPLES, TEST_SECTOR_MASK)
                .unwrap();
        let indices: [u32; STORAGE_SEAL_SAMPLES] = std::array::from_fn(|i| indices_vec[i]);
        let witnesses: [StorageSealSampleWitness; STORAGE_SEAL_SAMPLES] =
            std::array::from_fn(|i| StorageSealSampleWitness {
                index: indices[i],
                parent_col_digest: fx.parent_col_digest,
                data_node: fx.data_nodes[indices[i] as usize],
            });
        let openings: [StorageSealSampleOpening; STORAGE_SEAL_SAMPLES] =
            std::array::from_fn(|i| {
                let idx = indices[i];
                let (_, _, col_leaf, replica_leaf) =
                    compute_storage_seal_sample(&replica_id, &witnesses[i]).unwrap();
                StorageSealSampleOpening {
                    index: idx,
                    parent_index: 0,
                    parent_col_digest: fx.parent_col_digest,
                    data_node: witnesses[i].data_node,
                    col_leaf,
                    replica_leaf,
                    col_merkle_proof: extract_rp_proof(&fx.col_tree, idx),
                    replica_merkle_proof: extract_rp_proof(&fx.rep_tree, idx),
                    data_merkle_proof: extract_rp_proof(&fx.data_tree, idx),
                    parent_merkle_proof: extract_rp_proof(&fx.col_tree, 0),
                }
            });
        let pi = StorageSealPublicInputs {
            stage,
            profile: fx.rec.profile,
            pc_id,
            ticket,
            replica_id,
            comm_d: fx.rec.comm_d,
            comm_c: fx.rec.comm_c,
            comm_r: fx.rec.comm_r,
            stage_seed: seed,
            beacon,
            precommit_height: fx.rec.precommit_height,
            challenge_height: fx.rec.precommit_height + fx.rec.min_delay,
            indices,
            openings: openings.clone(),
        };
        let proof_bytes = prove_storage_seal_stark(&witnesses, &pi).unwrap();
        (openings, proof_bytes, indices_vec)
    };

    let sign_pc = |rec: &Fip106SectorRecord, proof_bytes: &[u8]| {
        let (_, ctx, _, _) = rec.derive_ids().unwrap();
        let body = encode_precommit_unsigned_body(
            &ctx,
            &rec.provider_pubkey,
            &rec.comm_c,
            &rec.comm_r,
            proof_bytes,
        )
        .unwrap();
        let digest = porep_hash("message", &body);
        (kp.sign(&digest).unwrap(), digest, body.len())
    };
    let sign_pv = |rec: &Fip106SectorRecord, pc_id: [u8; 32], proof_bytes: &[u8]| {
        let body = encode_provecommit_unsigned_body(
            rec.chain_id,
            &rec.genesis_hash,
            &rec.profile,
            &pc_id,
            proof_bytes,
        )
        .unwrap();
        let digest = porep_hash("message", &body);
        (kp.sign(&digest).unwrap(), digest, body.len())
    };

    let fx42 = seal_fixture(
        Fip106SectorRecord {
            chain_id,
            genesis_hash: genesis,
            profile,
            provider_pubkey: kp.pubkey.clone(),
            sector_number: 42,
            reg_epoch: 7,
            reg_anchor,
            beacon_0,
            kind: 0,
            assignment_id: [0u8; 32],
            comm_d: [0u8; 32],
            comm_c: [0u8; 32],
            comm_r: [0u8; 32],
            replaces_pc_id: [0u8; 32],
            precommit_height: 100,
            min_delay: 10,
            prove_window: 50,
        },
        42,
    );
    let r42 = fx42.rec.clone();
    let (prov_id, _, t42, pc42) = r42.derive_ids().unwrap();
    let (op42_0, p42_0, idx42_0) = mk_seal_proof(&fx42, 0, beacon_0, r42.screen_seed().unwrap());
    let (sig42_0, pc42_msg_digest, pc42_body_len) = sign_pc(&r42, &p42_0);
    let (op42_1, p42_1, idx42_1) =
        mk_seal_proof(&fx42, 1, beacon_1, r42.challenge_seed(&beacon_1).unwrap());
    let (sig42_1, pv42_msg_digest, pv42_body_len) = sign_pv(&r42, pc42, &p42_1);

    let db = tmp_path("a08-sqlite", "sqlite");
    {
        let eng = Fip106AdmissionEngine::new_for_network(
            Arc::new(SqliteStateProvider::open(&db).unwrap()),
            chain_id,
            genesis,
        )
        .with_sector_depth(TEST_SECTOR_DEPTH);
        // Unregistered profile MUST fail.
        assert!(eng.precommit(&r42, pc42, op42_0.clone(), &p42_0, &sig42_0).is_err());

        assert!(eng.register_profile([0x33; 32]).is_err());
        eng.register_profile(profile).unwrap();
        eng.authorize_assignment(assignment_id).unwrap();

        // Unauthorized AC assignment MUST fail.
        let fx_unauth = seal_fixture(
            Fip106SectorRecord {
                sector_number: 99,
                kind: 1,
                assignment_id: [0x99; 32],
                ..r42.clone()
            },
            99,
        );
        let (_, _, _, pc_u) = fx_unauth.rec.derive_ids().unwrap();
        let (opu, pu, _) =
            mk_seal_proof(&fx_unauth, 0, beacon_0, fx_unauth.rec.screen_seed().unwrap());
        let (sigu, _, _) = sign_pc(&fx_unauth.rec, &pu);
        assert!(eng.precommit(&fx_unauth.rec, pc_u, opu, &pu, &sigu).is_err());

        // Bad signature rejected before STARK.
        let mut bad_sig = sig42_0.clone();
        bad_sig[0] ^= 1;
        assert!(eng
            .precommit(&r42, pc42, op42_0.clone(), &p42_0, &bad_sig)
            .unwrap_err()
            .to_string()
            .contains("signature"));

        // Tampered Merkle opening rejected (`[ZK-C02]`).
        let mut bad_openings = op42_0.clone();
        bad_openings[0].data_node[0] ^= 1;
        assert!(eng
            .precommit(&r42, pc42, bad_openings, &p42_0, &sig42_0)
            .is_err());

        // Tampered STARK proof rejected.
        let mut bad_proof = p42_0.clone();
        let mid = bad_proof.len() / 2;
        bad_proof[mid] ^= 1;
        let (bad_p_sig, _, _) = sign_pc(&r42, &bad_proof);
        assert!(eng
            .precommit(&r42, pc42, op42_0.clone(), &bad_proof, &bad_p_sig)
            .is_err());

        // Valid stage-0 PreCommit for sector 42.
        eng.precommit(&r42, pc42, op42_0.clone(), &p42_0, &sig42_0).unwrap();

        // Reject at challenge boundary (110 <= 110); accept at 111.
        assert!(eng
            .prove_commit(pc42, 110, beacon_1, op42_1.clone(), &p42_1, &sig42_1)
            .is_err());
        eng.prove_commit(pc42, 111, beacon_1, op42_1.clone(), &p42_1, &sig42_1)
            .unwrap();
        assert_eq!(eng.credited_lineage_count().unwrap(), 1);
    }

    // Reopen #1: fresh SqliteStateProvider + Fip106AdmissionEngine!
    let fx43 = seal_fixture(
        Fip106SectorRecord {
            sector_number: 43,
            reg_epoch: 8,
            kind: 1,
            assignment_id,
            replaces_pc_id: pc42,
            precommit_height: 130,
            ..r42.clone()
        },
        43,
    );
    let r43 = fx43.rec.clone();
    let (_, _, t43, pc43) = r43.derive_ids().unwrap();
    {
        let eng = Fip106AdmissionEngine::new_for_network(
            Arc::new(SqliteStateProvider::open(&db).unwrap()),
            chain_id,
            genesis,
        )
        .with_sector_depth(TEST_SECTOR_DEPTH);
        assert_eq!(eng.high_water_sector(&prov_id).unwrap(), Some(42));
        assert!(eng.is_comm_r_reserved(&r42.comm_r).unwrap());
        assert!(eng.is_profile_registered(&profile).unwrap());
        assert!(eng.is_assignment_authorized(&assignment_id).unwrap());
        assert_eq!(eng.credited_lineage_count().unwrap(), 1);

        let (op43_0, p43_0, _) = mk_seal_proof(&fx43, 0, beacon_0, r43.screen_seed().unwrap());
        let (sig43_0, _, _) = sign_pc(&r43, &p43_0);
        eng.precommit(&r43, pc43, op43_0, &p43_0, &sig43_0).unwrap();

        // <= 1 pending replacement MUST reject a concurrent second successor for pc42!
        let fx43_dup = seal_fixture(
            Fip106SectorRecord {
                sector_number: 45,
                ..r43.clone()
            },
            45,
        );
        let (_, _, _, pc43_dup) = fx43_dup.rec.derive_ids().unwrap();
        let (opd, pd, _) =
            mk_seal_proof(&fx43_dup, 0, beacon_0, fx43_dup.rec.screen_seed().unwrap());
        let (sigd, _, _) = sign_pc(&fx43_dup.rec, &pd);
        assert!(eng.precommit(&fx43_dup.rec, pc43_dup, opd, &pd, &sigd).is_err());

        // Expire sector 43 past height 190.
        let exp = eng.expire_pending(pc43, 191).unwrap();
        assert_eq!(exp.status, Fip106SectorStatus::Expired);
    }

    // Reopen #2: expired sector 43's comm_r MUST remain permanently reserved & hw == 43!
    let fx44 = seal_fixture(
        Fip106SectorRecord {
            sector_number: 44,
            reg_epoch: 9,
            precommit_height: 200,
            ..r43.clone()
        },
        44,
    );
    let r44 = fx44.rec.clone();
    let (_, _, t44, pc44) = r44.derive_ids().unwrap();
    {
        let eng = Fip106AdmissionEngine::new_for_network(
            Arc::new(SqliteStateProvider::open(&db).unwrap()),
            chain_id,
            genesis,
        )
        .with_sector_depth(TEST_SECTOR_DEPTH);
        assert_eq!(eng.high_water_sector(&prov_id).unwrap(), Some(43));
        assert!(eng.is_comm_r_reserved(&r43.comm_r).unwrap());

        // Reusing sector number 43 MUST fail.
        let fx_low = seal_fixture(
            Fip106SectorRecord {
                sector_number: 43,
                precommit_height: 200,
                ..r43.clone()
            },
            143,
        );
        let (_, _, _, pc_low) = fx_low.rec.derive_ids().unwrap();
        let (opl, pl, _) = mk_seal_proof(&fx_low, 0, beacon_0, fx_low.rec.screen_seed().unwrap());
        let (sigl, _, _) = sign_pc(&fx_low.rec, &pl);
        assert!(eng.precommit(&fx_low.rec, pc_low, opl, &pl, &sigl).is_err());

        // Reusing expired sector 43's comm_r MUST fail (rejected before STARK).
        let r_reuse = Fip106SectorRecord {
            comm_r: r43.comm_r,
            ..r44.clone()
        };
        let (_, _, _, pc_ru) = r_reuse.derive_ids().unwrap();
        let (op44_0, p44_0, _) = mk_seal_proof(&fx44, 0, beacon_0, r44.screen_seed().unwrap());
        let (sigru, _, _) = sign_pc(&r_reuse, &p44_0);
        assert!(eng.precommit(&r_reuse, pc_ru, op44_0.clone(), &p44_0, &sigru).is_err());

        // Stale pc43 ID MUST fail for sector 44.
        let (sig44_0, _, _) = sign_pc(&r44, &p44_0);
        assert!(eng.precommit(&r44, pc43, op44_0.clone(), &p44_0, &sig44_0).is_err());

        // Valid replacement sector 44 stage-0 & stage-1 with real Winterfell proofs!
        eng.precommit(&r44, pc44, op44_0, &p44_0, &sig44_0).unwrap();
        let (op44_1, p44_1, _) =
            mk_seal_proof(&fx44, 1, beacon_1, r44.challenge_seed(&beacon_1).unwrap());
        let (sig44_1, _, _) = sign_pv(&r44, pc44, &p44_1);
        eng.prove_commit(pc44, 211, beacon_1, op44_1, &p44_1, &sig44_1)
            .unwrap();
    }

    // Reopen #3: verify single credited lineage across Retired(42), Expired(43), Active(44).
    {
        let eng = Fip106AdmissionEngine::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert_eq!(eng.credited_lineage_count().unwrap(), 1);
        assert_eq!(eng.get_entry(&pc42).unwrap().unwrap().status, Fip106SectorStatus::Retired);
        assert_eq!(eng.get_entry(&pc43).unwrap().unwrap().status, Fip106SectorStatus::Expired);
        assert_eq!(eng.get_entry(&pc44).unwrap().unwrap().status, Fip106SectorStatus::Active);
        assert_eq!(eng.high_water_sector(&prov_id).unwrap(), Some(44));
    }
    // Reopen in a separate OS process, with no access to the original in-memory cache.
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "v046_r6_tests::read_restarted_registry", "--nocapture"])
        .env("FORT_REOPEN_DB", &db)
        .env("FORT_REOPEN_IDS", [prov_id, pc42, pc43, pc44].map(hex::encode).join(","))
        .output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stdout).contains("registry-reopened"));
    cleanup_sqlite(&db);

    let vec_json = serde_json::json!({
        "chain_id": chain_id,
        "genesis_hash_hex": hex::encode(genesis),
        "profile_hex": hex::encode(profile),
        "provider_pubkey_hex": hex::encode(&kp.pubkey),
        "provider_id_hex": hex::encode(prov_id),
        "assignment_id_hex": hex::encode(assignment_id),
        "reg_anchor_hex": hex::encode(reg_anchor),
        "beacon_0_hex": hex::encode(beacon_0),
        "beacon_1_hex": hex::encode(beacon_1),
        "sector_42": {
            "sector_number": 42,
            "reg_epoch": 7,
            "kind": 0,
            "assignment_id_hex": hex::encode([0u8; 32]),
            "comm_d_hex": hex::encode(r42.comm_d),
            "comm_c_hex": hex::encode(r42.comm_c),
            "comm_r_hex": hex::encode(r42.comm_r),
            "replaces_pc_id_hex": hex::encode(r42.replaces_pc_id),
            "precommit_height": 100,
            "min_delay": 10,
            "prove_window": 50,
            "reference_replica_id_hex": hex::encode(fort_node::reference_data::replica_id(
                &prov_id, r42.sector_number, &t42, &r42.comm_d)),
            "ticket_hex": hex::encode(t42),
            "pc_id_hex": hex::encode(pc42),
            "screen_seed_hex": hex::encode(r42.screen_seed().unwrap()),
            "challenge_seed_hex": hex::encode(r42.challenge_seed(&beacon_1).unwrap()),
            "screen_indices": idx42_0,
            "challenge_indices": idx42_1,
            "precommit_proof_hex": hex::encode(&p42_0),
            "precommit_unsigned_len": pc42_body_len,
            "precommit_msg_digest_hex": hex::encode(pc42_msg_digest),
            "provecommit_proof_hex": hex::encode(&p42_1),
            "provecommit_unsigned_len": pv42_body_len,
            "provecommit_msg_digest_hex": hex::encode(pv42_msg_digest),
        },
        "sector_43": {
            "sector_number": 43,
            "reg_epoch": 8,
            "kind": 1,
            "comm_d_hex": hex::encode(r43.comm_d),
            "comm_c_hex": hex::encode(r43.comm_c),
            "comm_r_hex": hex::encode(r43.comm_r),
            "replaces_pc_id_hex": hex::encode(pc42),
            "precommit_height": 130,
            "ticket_hex": hex::encode(t43),
            "pc_id_hex": hex::encode(pc43),
        },
        "sector_44": {
            "sector_number": 44,
            "reg_epoch": 9,
            "kind": 1,
            "comm_d_hex": hex::encode(r44.comm_d),
            "comm_c_hex": hex::encode(r44.comm_c),
            "comm_r_hex": hex::encode(r44.comm_r),
            "replaces_pc_id_hex": hex::encode(pc42),
            "precommit_height": 200,
            "ticket_hex": hex::encode(t44),
            "pc_id_hex": hex::encode(pc44),
        }
    });
    export_vector_json("a08-fip106.json", &vec_json);
    println!("[V046-A08] PASS: Winterfell StorageSealAir stage-0/1 proofs verified, 3 SQLite reopen cycles retained hw/reserved comm_r/profile/assignment/1 lineage (42 Retired, 43 Expired, 44 Active)");
}

// ================================================================================================
// A12: 210/210 C(10,6) Cauchy checks, 10 active HTTP provider servers + 5 spare HTTP servers
//      (spare-10 offline fallback), verified floor halt across SQLite reopen, timed detect ->
//      transfer -> fsync -> signed ShardSealConfirmation -> pruning resume, dual-signed appeal!
// ================================================================================================
async fn spawn_shard_server(
    dir: PathBuf,
    seg_id: [u8; 32],
    kp: PqKeypair,
    online: Arc<std::sync::atomic::AtomicBool>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let provider_id = derive_provider_id(&kp.pubkey);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let dir = dir.clone();
            let kp = kp.clone();
            let online = online.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let dir = dir.clone();
                            let kp = kp.clone();
                            let online = online.clone();
                            async move {
                                if !online.load(std::sync::atomic::Ordering::SeqCst) {
                                    return Ok::<_, std::convert::Infallible>(
                                        http::Response::builder()
                                            .status(StatusCode::SERVICE_UNAVAILABLE)
                                            .body(Full::new(Bytes::from_static(b"offline")))
                                            .unwrap(),
                                    );
                                }
                                let path = req.uri().path().to_string();
                                if req.method() == Method::GET && path.starts_with("/shard/") {
                                    let idx: u16 = path["/shard/".len()..].parse().unwrap_or(999);
                                    let fp = dir.join(format!("shard-{idx}.bin"));
                                    match std::fs::read(&fp) {
                                        Ok(bytes) => Ok(http::Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(bytes)))
                                            .unwrap()),
                                        Err(_) => Ok(http::Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::from_static(b"missing")))
                                            .unwrap()),
                                    }
                                } else if req.method() == Method::PUT && path.starts_with("/shard/") {
                                    let idx: u16 = path["/shard/".len()..].parse().unwrap_or(999);
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    let fp = dir.join(format!("shard-{idx}.bin"));
                                    let f = std::fs::File::create(&fp).unwrap();
                                    (&f).write_all(&body).unwrap();
                                    f.sync_all().unwrap();
                                    let root = fip113_merkle_root_chunks(&body, 4096).0;
                                    let mut confirm = ShardSealConfirmation {
                                        segment_id: seg_id,
                                        shard_index: idx,
                                        provider_id,
                                        shard_root: root,
                                        sealed_epoch: 12,
                                        signature: Vec::new(),
                                    };
                                    confirm.signature = kp.sign(&confirm.digest()).unwrap();
                                    let js = serde_json::to_vec(&confirm).unwrap();
                                    Ok(http::Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(js)))
                                        .unwrap())
                                } else {
                                    Ok(http::Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"nope")))
                                        .unwrap())
                                }
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn r6_a12_real_spare_reassignment_transfer_seal_restart_pruning_and_appeals() {
    let data: [Vec<u8>; 6] = std::array::from_fn(|i| {
        let mut b = vec![0u8; 16_384];
        for (j, x) in b.iter_mut().enumerate() {
            *x = ((i * 53 + j * 17) & 0xff) as u8;
        }
        b
    });
    let encoded = cauchy_encode_6_10(&data);
    let shard_roots: [[u8; 32]; 10] =
        std::array::from_fn(|i| fip113_merkle_root_chunks(&encoded[i], 4096).0);

    // Exhaustive 210/210 C(10,6) recovery combinations!
    let mut combos = 0usize;
    for a in 0..10 {
        for b in (a + 1)..10 {
            for c in (b + 1)..10 {
                for d in (c + 1)..10 {
                    for e in (d + 1)..10 {
                        for f in (e + 1)..10 {
                            let surv: Vec<_> = [a, b, c, d, e, f]
                                .into_iter()
                                .map(|i| (i, encoded[i].clone()))
                                .collect();
                            assert_eq!(cauchy_decode_6_10(&surv).unwrap(), data);
                            combos += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(combos, 210);

    let root_dir = tmp_path("a12-http", "dir");
    let raw_dir = root_dir.join("raw");
    std::fs::create_dir_all(&raw_dir).unwrap();
    for i in 0..6 {
        std::fs::write(raw_dir.join(format!("raw-{i}.blk")), &data[i]).unwrap();
    }
    let seg_id = sha3_256(b"fort:v046:a12:segment-1");

    // 10 active provider HTTP servers + 5 spare HTTP servers (spare-10 intentionally offline!).
    let mut servers = Vec::new();
    let mut online_flags = Vec::new();
    let mut kps = Vec::new();
    let mut addrs = Vec::new();
    for i in 0..15usize {
        let dir = root_dir.join(if i < 10 {
            format!("prov-{i}")
        } else {
            format!("spare-{i}")
        });
        std::fs::create_dir_all(&dir).unwrap();
        if i < 10 {
            std::fs::write(dir.join(format!("shard-{i}.bin")), &encoded[i]).unwrap();
        }
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(i != 10)); // spare-10 offline!
        let (addr, h) = spawn_shard_server(dir, seg_id, kp.clone(), flag.clone()).await;
        kps.push(kp);
        online_flags.push(flag);
        addrs.push(addr);
        servers.push(h);
    }

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mk_placement = |shard_idx: usize, prov_idx: usize, sig: Option<Vec<u8>>| VerifiedShardPlacement {
        shard_index: shard_idx as u16,
        provider_id: derive_provider_id(&kps[prov_idx].pubkey),
        provider_pubkey: kps[prov_idx].pubkey.clone(),
        endpoint_url: format!("http://{}", addrs[prov_idx]),
        shard_root: shard_roots[shard_idx],
        verified_epoch: 12,
        seal_confirm_sig: sig,
    };
    let initial_placements: Vec<_> = (0..10).map(|i| mk_placement(i, i, None)).collect();

    let db = tmp_path("a12-coord", "sqlite");
    // A v0.4.6 placement-only approval must stay unusable across restart.
    {
        let store = SqliteStateProvider::open(&db).unwrap();
        let mut b = StateWriteBatch::default();
        let mut key = b"fl:".to_vec();
        key.extend_from_slice(&seg_id);
        b.storage.insert((fort_node::fip111_repair_registry_address(), key),
                         Some(br#""PruningAllowed""#.to_vec()));
        fort_state::StateProvider::commit_batch(&store, b).unwrap();
    }
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert_eq!(coord.load_pruning_floor(&seg_id).unwrap(), PruningFloorState::HaltedBelowVerifiedFloor);
        assert!(coord.try_prune_raw_dir(&seg_id, &raw_dir, 6).is_err());
        assert!(raw_dir.join("raw-0.blk").exists());
    }
    let loss_started = Instant::now();
    // Drop 5 active providers (0..5) -> 5/10 verified -> HALT pruning & persist across SQLite reopen!
    for i in 0..5 {
        online_flags[i].store(false, std::sync::atomic::Ordering::SeqCst);
    }
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        let floor = coord.save_placements(&seg_id, &initial_placements[5..], 6).unwrap();
        assert_eq!(floor, PruningFloorState::HaltedBelowVerifiedFloor);
    }
    // Reopen SQLite and prove pruning stays halted & raw files remain intact!
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert_eq!(coord.load_pruning_floor(&seg_id).unwrap(), PruningFloorState::HaltedBelowVerifiedFloor);
        assert!(coord.try_prune_raw_dir(&seg_id, &raw_dir, 6).is_err());
        assert!(raw_dir.join("raw-0.blk").exists());
    }

    // Restore provider 4 -> 6/10 survivors; 0..4 stay permanently failed.
    online_flags[4].store(true, std::sync::atomic::Ordering::SeqCst);
    let t0 = Instant::now();
    let mut survivors = Vec::new();
    for s in 0..10usize {
        let uri: http::Uri = format!("http://{}/shard/{s}", addrs[s]).parse().unwrap();
        if let Ok(resp) = client.get(uri).await {
            if resp.status() == StatusCode::OK {
                let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
                if fip113_merkle_root_chunks(&bytes, 4096).0 == shard_roots[s] {
                    survivors.push((s, bytes));
                }
            }
        }
    }
    assert_eq!(survivors.len(), 6);
    let decoded = cauchy_decode_6_10(&survivors).unwrap();
    let reencoded = cauchy_encode_6_10(&decoded);

    // Try spares 10..15; spare-10 returns 503 so coordinator falls back to 11..=14!
    let mut next_spare_idx = 10usize;
    let mut spare_fallback_count = 0usize;
    let mut updated_placements: Vec<VerifiedShardPlacement> =
        (4..10).map(|s| mk_placement(s, s, None)).collect();
    let mut jobs = Vec::new();
    for lost in 0..4usize {
        loop {
            assert!(next_spare_idx < 15, "ran out of spares");
            let cand = next_spare_idx;
            next_spare_idx += 1;
            let req = Request::builder()
                .method(Method::PUT)
                .uri(format!("http://{}/shard/{lost}", addrs[cand]))
                .body(Full::new(Bytes::from(reencoded[lost].clone())))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            if resp.status() != StatusCode::OK {
                spare_fallback_count += 1;
                continue;
            }
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let confirm: ShardSealConfirmation = serde_json::from_slice(&body).unwrap();
            assert!(confirm.verify(&kps[cand].pubkey), "spare seal confirmation sig invalid");
            assert_eq!(confirm.shard_root, shard_roots[lost]);
            let failed_pid = derive_provider_id(&kps[lost].pubkey);
            let spare_pid = derive_provider_id(&kps[cand].pubkey);
            assert_ne!(failed_pid, spare_pid);
            updated_placements.push(mk_placement(lost, cand, Some(confirm.signature.clone())));
            jobs.push(ShardRepairJob {
                segment_id: seg_id,
                shard_index: lost as u16,
                failed_provider_id: failed_pid,
                spare_provider_id: spare_pid,
                detected_epoch: 12,
                deadline_epoch: 14,
                completed_epoch: Some(12),
                repair_confirm_digest: confirm.digest(),
            });
            break;
        }
    }
    assert_eq!(spare_fallback_count, 1, "must have fallen back past offline spare-10");
    assert_eq!(updated_placements.len(), 10);

    // Dual-signed in-range AppealRecord [1024..5120) vs OOB [14000..18096).
    let challenger = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let challenge_id = sha3_256(b"fort:v046:a12:appeal-1");
    let mut appeal = ArchiveAppealRecord {
        segment_id: seg_id, challenge_id,
        challenger_pubkey: challenger.pubkey.clone(),
        provider_pubkey: kps[7].pubkey.clone(),
        shard_index: 7,
        shard_len: 16_384,
        range_offset: 1024,
        range_len: 4096,
        request_epoch: 12,
        deadline_epoch: 14,
        response_digest: sha3_256(&encoded[7][1024..5120]),
        recorded_outcome: "FulfilledInRange".into(),
        challenger_sig: Vec::new(),
        provider_sig: Vec::new(),
    };
    let ad = appeal.digest();
    appeal.challenger_sig = challenger.sign(&ad).unwrap();
    appeal.provider_sig = kps[7].sign(&ad).unwrap();

    let mut bad_oob = appeal.clone();
    bad_oob.range_offset = 14_000;
    let obd = bad_oob.digest();
    bad_oob.challenger_sig = challenger.sign(&obd).unwrap();
    bad_oob.provider_sig = kps[7].sign(&obd).unwrap();

    let plan = fort_node::archive::RecoveryPlan {
        segment_id: seg_id, roots: shard_roots,
        failed: (0..4).map(|i| (i as u16, derive_provider_id(&kps[i].pubkey))).collect(),
        detected_epoch: 12, deadline_epoch: 14,
        required_appeals: vec![fort_node::archive::RequiredAppeal {
            challenge_id, challenger_id: sha3_256(&challenger.pubkey), digest: appeal.digest(),
        }],
    };
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert_eq!(coord.save_placements(&seg_id, &updated_placements, 6).unwrap(),
                   PruningFloorState::HaltedBelowVerifiedFloor);
    }
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert!(coord.try_prune_raw_dir(&seg_id, &raw_dir, 6).is_err());
        let ap = std::slice::from_ref(&appeal);
        for n in 0..jobs.len() {
            assert!(coord.commit_recovery(&plan, &updated_placements, &jobs[..n], ap).is_err());
        }
        assert!(coord.commit_recovery(&plan, &updated_placements, &jobs, &[]).is_err());
        assert!(coord.commit_recovery(&plan, &updated_placements, &jobs, &[bad_oob.clone()]).is_err());
        let mut invalid = jobs.clone();
        invalid[0].repair_confirm_digest[0] ^= 1;
        assert!(coord.commit_recovery(&plan, &updated_placements, &invalid, ap).is_err());
        invalid[0] = jobs[0].clone();
        invalid[0].completed_epoch = Some(15);
        assert!(coord.commit_recovery(&plan, &updated_placements, &invalid, ap).is_err());
        assert!(coord.load_repair_job(&seg_id, 0).unwrap().is_none());
        assert!(coord.load_appeal(&challenge_id).unwrap().is_none());
        assert!(coord.record_appeal(&bad_oob).is_err());
        assert!(coord.record_appeal(&appeal).is_err());
        // Require both assigned roles, even with valid signatures on a replacement record.
        let mut same = appeal.clone();
        same.challenger_pubkey = same.provider_pubkey.clone();
        same.challenger_sig = kps[7].sign(&same.digest()).unwrap();
        same.provider_sig = same.challenger_sig.clone();
        assert_ne!(same.digest(), ad);
        assert!(!same.verify_bounds_and_sigs());
        let mut other = appeal.clone();
        other.challenger_pubkey = kps[8].pubkey.clone();
        other.challenger_sig = kps[8].sign(&other.digest()).unwrap();
        other.provider_sig = kps[7].sign(&other.digest()).unwrap();
        assert!(other.verify_bounds_and_sigs());
        let mut changed = plan.clone();
        changed.required_appeals[0].digest = other.digest();
        assert!(coord.commit_recovery(&changed, &updated_placements, &jobs, &[other]).is_err());
        let mut wrong_provider = appeal.clone();
        wrong_provider.provider_pubkey = kps[8].pubkey.clone();
        assert_ne!(wrong_provider.digest(), ad);
        let mut wrong_segment = appeal.clone();
        wrong_segment.segment_id[0] ^= 1;
        assert_ne!(wrong_segment.digest(), ad);
        assert!(coord.load_appeal(&challenge_id).unwrap().is_none());
        coord.commit_recovery(&plan, &updated_placements, &jobs, ap).unwrap();
    }
    let repair_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Restart SQLite and verify placements, floor, repair jobs, appeal, and fresh shard readback.
    {
        let coord = ArchiveRepairCoordinator::new(Arc::new(SqliteStateProvider::open(&db).unwrap()));
        assert_eq!(coord.load_placements(&seg_id).unwrap().len(), 10);
        assert_eq!(coord.load_pruning_floor(&seg_id).unwrap(), PruningFloorState::HaltedPendingSeal);
        for lost in 0..4u16 {
            let j = coord.load_repair_job(&seg_id, lost).unwrap().unwrap();
            assert_ne!(j.failed_provider_id, j.spare_provider_id);
            assert!(j.completed_epoch.unwrap() <= j.deadline_epoch);
        }
        let loaded_ap = coord.load_appeal(&challenge_id).unwrap().unwrap();
        assert_eq!(loaded_ap.recorded_outcome, "FulfilledInRange");
        let read = |p: &VerifiedShardPlacement| {
            let n = p.shard_index as usize;
            let dir = if n < 4 { format!("spare-{}", n+11) } else { format!("prov-{n}") };
            Ok(std::fs::read(root_dir.join(dir).join(format!("shard-{n}.bin")))?)
        };
        assert_eq!(coord.rescan_recovery(&seg_id, read).unwrap(), 10);
        let elapsed = loss_started.elapsed().as_secs_f64()*1000.0;
        let placements = coord.load_placements(&seg_id).unwrap();
        for i in 0..4 {
            let p = placements.iter().find(|p| p.shard_index == i).unwrap();
            let data = read(p).unwrap();
            let piece = fort_node::reference_data::ArchivePiece {
                segment: seg_id, shard: i, offset: u64::from(i)*32768,
                useful_len: encoded[i as usize].len() as u64,
                root: shard_roots[i as usize], bytes: &data,
            };
            let root = fort_node::reference_data::archive_comm_d(&[piece]).unwrap();
            assert_eq!(root, fort_node::reference_data::archive_comm_d(&[
                fort_node::reference_data::ArchivePiece{bytes:&encoded[i as usize], ..piece}
            ]).unwrap());
            assert_ne!(root, fort_node::reference_data::reserved_comm_d());
            if i == 0 {
                if let Some(dest) = std::env::var_os("FORT_A12_PACKED_FIXTURE") {
                    // Stage the *recovered* first share only after restart and
                    // manifest comparison. Preserve Fr32 packing and zero fill.
                    let mut packed = Vec::new();
                    for raw in data.chunks(127) {
                        let mut group = [0;127];
                        group[..raw.len()].copy_from_slice(raw);
                        packed.extend(fort_node::reference_data::pack_fr32(&group).concat());
                    }
                    packed.resize(1 << 20, 0);
                    let mut file = std::fs::OpenOptions::new().create_new(true).write(true).open(dest).unwrap();
                    file.write_all(&packed).unwrap();
                    file.sync_all().unwrap();
                    println!("A12 recovered_share=0 packed_prefix_bytes={} full_comm_d={}", packed.len(), hex::encode(root));
                }
            }
        }
        println!("A12 recovered_roots=10 replacement_data_roots=4 loss_to_data_check_ms={:.2} capacity=0",
                 loss_started.elapsed().as_secs_f64()*1000.0);
        for corrupt in [true, false] {
            let outcome = coord.rescan_recovery(&seg_id, |p| {
                if p.shard_index != 7 { return read(p); }
                if corrupt { return Ok(vec![0; 16_384]); }
                Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
            });
            assert!(outcome.unwrap_err().to_string().contains("appealed shard"));
        }
        assert_eq!(coord.rescan_recovery(&seg_id, |p| {
            if p.shard_index == 6 { return Ok(vec![]); }
            read(p)
        }).unwrap(), 9);
        for corrupt in [true, false] {
            let result = coord.rescan_recovery(&seg_id, |p| {
                if p.shard_index != 2 { return read(p); }
                if corrupt { return Ok(vec![0; 16_384]); }
                Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
            });
            assert!(result.unwrap_err().to_string().contains("replacement shard"));
        }
        // Lose five original, unappealed pieces while retaining all replacements.
        assert!(coord.rescan_recovery(&seg_id, |p| {
            if p.shard_index >= 4 && p.shard_index != 7 { return Ok(vec![]); }
            read(p)
        }).unwrap_err().to_string().contains("insufficient readable"));
        for n in 5..10 {
            std::fs::write(root_dir.join(format!("prov-{n}/shard-{n}.bin")), b"lost").unwrap();
        }
        assert!(coord.rescan_recovery(&seg_id, read).is_err());
        assert!(coord.try_prune_raw_dir(&seg_id, &raw_dir, 6).is_err());
        assert!(raw_dir.join("raw-0.blk").exists());
        assert_eq!(coord.load_appeal(&challenge_id).unwrap().unwrap(), appeal);
        println!("loss_to_rescan_ms={elapsed:.2} sector_seal=unconfirmed legacy_halted=true assigned_appeals=true unreadable_appeal_halted=true");
    }

    for h in servers {
        h.abort();
    }
    cleanup_sqlite(&db);
    let _ = std::fs::remove_dir_all(&root_dir);
    println!(
        "[V046-A12] PASS: combos=210 halt_persisted_at_5=true spare_fallback=1 distinct_spares=11..14 repair_ms={repair_ms:.2} signed_file_receipts=4 appeal_persisted=true pruned=0"
    );
}

// ================================================================================================
// A10: Distinct 32-region SHAKE256-scheduled cold reads, duplicate-region rejection, alternating
//      A/B + B/A paired 100-block arms with active follower catch-up, queue/verify tail metrics!
// ================================================================================================
#[tokio::test]
async fn r6_a10_distinct_32_region_cold_read_async_pipeline_and_worst_block_cost() {
    let full = std::env::var("FORT_A10_FULL_32GIB").as_deref() == Ok("1");
    let num_regions: usize = if full { 1 << 23 } else { 64 };
    let path = tmp_path("a10-sector", "bin");
    let f = std::fs::OpenOptions::new().create_new(true).write(true).open(&path).unwrap();
    let _guard = TempFileGuard(path.clone());
    let mut buf = Vec::with_capacity(4 << 20);
    let tree = FullOctaryTree::from_regions((0..num_regions).map(|r| {
        let mut reg = [0u8; 4096];
        for (j, word) in reg.chunks_exact_mut(8).enumerate() {
            word.copy_from_slice(&((r as u64) << 16 | j as u64).to_le_bytes());
        }
        buf.extend_from_slice(&reg);
        if buf.len() == 4 << 20 || r+1 == num_regions {
            f.write_all_at(&buf, ((r+1) * 4096 - buf.len()) as u64).unwrap();
            buf.clear();
        }
        reg
    }));
    f.sync_all().unwrap();
    let meta = f.metadata().unwrap();
    assert_eq!(meta.len(), num_regions as u64 * 4096);
    assert!(meta.blocks() * 512 >= meta.len());
    println!("A10 fixture_bytes={} blocks={} full={} local_only=true", meta.len(), meta.blocks(), full);
    drop(f);
    let comm_r = tree.root;
    let rf = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
        }
        unsafe {
            assert_eq!(fcntl(rf.as_raw_fd(), 48 /* F_NOCACHE */, 1), 0);
        }
    }

    let post_kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
    let rf = Arc::new(rf);
    let tree = Arc::new(tree);
    let post_kp = Arc::new(post_kp);
    let key = post_kp.clone();
    let file = rf.clone();
    let record = Fip106SectorRecord {
        chain_id:4099, genesis_hash:[2;32], profile:fip106_storage_seal_profile_v2(),
        provider_pubkey:key.pubkey.clone(), sector_number:42,reg_epoch:0,
        reg_anchor:[4;32],beacon_0:[5;32],kind:1,assignment_id:[6;32],comm_d:[7;32],
        comm_c:[8;32],comm_r,replaces_pc_id:[0;32],precommit_height:1,min_delay:2,prove_window:2,
    };
    let window = move |ep| fort_node::post_window::PostWindow::derive(
        &record,ep,3,[0xbb;32],post_h("fixture-beacon",&ep.to_le_bytes())).unwrap();
    let scheduled = window.clone();
    let build_distinct_resp = move |epoch: u64| -> (Vec<u8>, [u32; 32]) {
        let w = window(epoch);
        let idxs = if full { w.indices() } else {
            derive_fip107_region_indices(w.header()[117..].try_into().unwrap(), (num_regions as u32)-1).unwrap()
        };
        let mut body = Vec::with_capacity(FIP107_RESPONSE_BYTES);
        body.extend_from_slice(w.header());
        body.resize(FIP107_BODY_BYTES,0);
        for (q, &ri) in idxs.iter().enumerate() {
            let off = 149 + q * FIP107_OPENING_BYTES;
            file.read_exact_at(&mut body[off..off+4096], (ri as u64) * 4096).unwrap();
            let sibs = tree.open_region_siblings(ri);
            body[off + 4096..off + FIP107_OPENING_BYTES].copy_from_slice(&sibs);
        }
        // Sign the identical transcript without copying the 187 KiB body.
        use sha3::Digest;
        let digest = sha3::Sha3_256::new().chain_update(b"fort:post:response:v2:")
            .chain_update(&body).finalize();
        let sig = key.sign(&digest).unwrap();
        body.extend_from_slice(&sig);
        (body, idxs)
    };

    // Assert duplicate-region response is strictly rejected by verify_fip107_response_bytes!
    let (sample_resp, sample_idxs) = build_distinct_resp(1);
    assert!(verify_fip107_response_bytes(&sample_resp, &post_kp.pubkey, Some(&comm_r), Some(&sample_idxs)));
    let mut dup_idxs = sample_idxs;
    dup_idxs[31] = dup_idxs[0];
    assert!(!verify_fip107_response_bytes(&sample_resp, &post_kp.pubkey, Some(&comm_r), Some(&dup_idxs)));

    assert!(!verify_fip107_response_bytes(&sample_resp, &post_kp.pubkey, None, Some(&sample_idxs)));
    let probe = PostAuditPipeline::start(8, DEFAULT_MAX_QUEUE_BYTES);
    let job = PostVerifyJob {
        response_bytes: sample_resp, provider_pubkey: post_kp.pubkey.clone(),
        expected_comm_r: Some(comm_r), region_indices: Some(sample_idxs),
        arrived_slot: 30, close_slot: 60, valid_opportunities: 24,
        required_opportunities: 18, enqueued_at: None,
    };
    let good = probe.try_enqueue(job.clone()).unwrap();
    let mut changed = job.clone();
    changed.expected_comm_r = Some([0; 32]);
    assert_ne!(good, probe.try_enqueue(changed).unwrap());
    let mut late = job.clone();
    late.arrived_slot = 61;
    assert_ne!(good, probe.try_enqueue(late).unwrap());
    let deferred = probe.try_submit(job.clone()).unwrap().await.unwrap();
    assert_eq!(deferred, (good, PostAuditOutcome::Accepted));
    let mut missing = job;
    missing.region_indices = None;
    assert!(probe.try_submit(missing).is_err());
    let st = probe.drain_and_shutdown().await;
    assert_eq!((st.accepted, st.invalid, st.late_rejected, st.cache_hits), (2,1,1,2));
    assert_eq!(st.verification_samples, 2, "cached responses cannot dilute verification timings");

    // One audit in four user blocks, with four reserved for drain per 100.
    // Long runs retain the same transaction mix and audit density.
    let rounds: usize = if full { 3 } else { 1 };
    let arm_blocks = rounds * 100;
    let audits = rounds * 24;
    println!("blocks_per_arm={arm_blocks} responses_per_arm={audits}");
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
    for i in 0..(arm_blocks as u64 + 4) {
        let (n, enc) = EncryptedNote::seal(
            &alice.payment_address(),
            10_000_000_000,
            NATIVE_FORT_ASSET_ID,
            format!("a10-{i}").as_bytes(),
        )
        .unwrap();
        deploy_b.new_notes.push((n.commitment(), enc));
    }

    let mk_cluster = |batch: &StateWriteBatch| {
        let mk = |idx: usize| {
            let mut cfg = NodeConfig::shared_network_default().unwrap();
            cfg.validator_key = keys[idx].clone();
            cfg.trusted_validators = roster.clone();
            cfg.max_retained_blocks = 300;
            FortNode::new(cfg, Arc::new(MemoryStateProvider::new()), FortVm::with_defaults().unwrap())
        };
        let l = mk(0);
        let r1 = mk(1);
        let r2 = mk(2);
        let f = mk(2);
        for n in [&l, &r1, &r2, &f] {
            n.provider().commit_batch(batch.clone()).unwrap();
        }
        (l, r1, r2, f)
    };

    let (probe_l, _, _, _) = mk_cluster(&deploy_b);
    let mk_tx = |node: &FortNode, leaf: u64, is_call: bool| {
        if !is_call {
            build_shielded_tx(node, &alice, &bob, leaf, 1000, 5_000_000, None, None, Vec::new(), Vec::new(), Vec::new(), 500_000)
        } else {
            let mut p = vec![0x01u8, 3u8];
            p.extend_from_slice(b"cnt");
            p.extend_from_slice(&leaf.to_le_bytes());
            build_shielded_tx(node, &alice, &bob, leaf, 1000, 10_000_000, Some(contract_addr), None, p, Vec::new(), Vec::new(), 800_000)
        }
    };
    let mut warmup = Vec::with_capacity(4);
    for i in 0..4usize {
        warmup.push(mk_tx(&probe_l, i as u64, i % 2 == 1));
    }
    let mut arm_txs = Vec::with_capacity(arm_blocks);
    for i in 0..arm_blocks {
        arm_txs.push(mk_tx(&probe_l, (i + 4) as u64, i % 2 == 1));
    }

    let run_arm = |with_post: bool| {
        let deploy_b = deploy_b.clone();
        let warmup = warmup.clone();
        let arm_txs = arm_txs.clone();
        let build = build_distinct_resp.clone();
        let schedule_for = scheduled.clone();
        let pk = post_kp.pubkey.clone();
        async move {
            let (l, r1, r2, follower) = mk_cluster(&deploy_b);
            for tx in warmup {
                l.submit_tx(tx).unwrap();
                let b = l.produce_block_now().await.unwrap();
                r1.apply_verified_block(b.clone()).await.unwrap();
                r2.apply_verified_block(b.clone()).await.unwrap();
                follower.apply_verified_block(b).await.unwrap();
            }
            let pipe = if with_post {
                Some(Arc::new(PostAuditPipeline::start(DEFAULT_MAX_QUEUE_ITEMS, DEFAULT_MAX_QUEUE_BYTES)))
            } else {
                None
            };
            let t_all = Instant::now();
            // A permanent dedicated worker can sleep directly on the bounded
            // mailbox. No runtime re-entry or executor scheduling per challenge.
            let (schedule, pending) = std::sync::mpsc::sync_channel::<(u64,Instant)>(
                audits.min(DEFAULT_MAX_QUEUE_ITEMS));
            let feeder = pipe.as_ref().map(|p| {
                let p = p.clone();
                std::thread::spawn(move || {
                    fort_node::post_pipeline::background_audit_thread();
                    let mut results = Vec::with_capacity(audits);
                    while let Ok((epoch,start)) = pending.recv() {
                        // Include all 32 reads, paths and signing in the timed arm.
                        let (bytes, indices) = build(epoch);
                        let job = PostVerifyJob {
                            response_bytes: bytes, provider_pubkey: pk.clone(),
                            expected_comm_r: Some(comm_r), region_indices: Some(indices),
                            arrived_slot: 30, close_slot: 60, valid_opportunities: 24,
                            required_opportunities: 18, enqueued_at: Some(start),
                        };
                        let ticket = if full { schedule_for(epoch).submit(&p, job) } else { p.try_submit(job) };
                        results.push(ticket.expect("scheduled audit dropped"));
                    }
                    results
                })
            });

            let mut lats = Vec::with_capacity(arm_blocks);
            for (i, tx) in arm_txs.into_iter().enumerate() {
                let t0 = Instant::now();
                let challenge = (with_post && i % 4 == 0 && i % 100 < 96)
                    .then(|| fort_node::post_pipeline::DueAudit::new(1 + (i/4) as u64, t0));
                let tx_id = l.submit_tx(tx).unwrap();
                let blk = l.produce_block_now().await.unwrap();
                r1.apply_verified_block(blk.clone()).await.unwrap();
                r2.apply_verified_block(blk.clone()).await.unwrap();
                let v1 = r1.signed_checkpoint().unwrap();
                let v2 = r2.signed_checkpoint().unwrap();
                let cert = FinalityCertificate {
                    chain_id: v1.chain_id, genesis_hash: v1.genesis_hash, height: v1.height,
                    block_hash: v1.block_hash, roots: v1.roots, manifest_hash: v1.manifest_hash,
                    attestations: vec![v1, v2],
                };
                l.import_verified_finality_certificate(cert).unwrap();
                assert!(l.get_receipt(&tx_id).unwrap().success);
                // Charge the wakeup to the transaction and retain the original
                // challenge time for end-to-end response accounting.
                if let Some(due) = challenge {
                    due.release(&schedule).expect("scheduled audit missed");
                }
                // Finality ends at import and successful receipt. Include follower
                // work in throughput and require its final roots before stopping.
                lats.push(t0.elapsed().as_micros() as u64);
                follower.apply_verified_block(blk).await.unwrap();
            }
            assert_eq!(follower.state_roots().unwrap(), l.state_roots().unwrap());
            drop(schedule);
            let drain = Instant::now();
            if let Some(fh) = feeder {
                let results = tokio::task::spawn_blocking(move || fh.join().unwrap()).await.unwrap();
                let mut distinct = BTreeSet::new();
                for result in results {
                    let (window, outcome) = result.await.unwrap();
                    assert_eq!(outcome, PostAuditOutcome::Accepted);
                    assert!(distinct.insert(window));
                }
                assert_eq!(distinct.len(), audits);
            }
            let mut stats_out = None;
            if let Some(p) = pipe {
                let st = Arc::try_unwrap(p).ok().unwrap().drain_and_shutdown().await;
                println!("local_only queue_max_us={} verify_p99_us={} verify_max_us={} samples={}",
                    st.max_queue_wait_us, st.p99_verify_us, st.worst_verify_us, st.verification_samples);
                assert_eq!(st.cache_hits, 0);
                println!("local_only reads={} drain_us={} missed={} unassessed={} invalid={} max_end_to_end_us={}",
                    audits * 32, drain.elapsed().as_micros(), st.dropped_full + st.late_rejected, st.unassessed,
                    st.invalid, st.max_end_to_end_us);
                assert_eq!((st.enqueued, st.accepted, st.in_flight_items, st.dropped_full), (audits as u64,audits as u64,0,0));
                stats_out = Some(st);
            }
            let dur = t_all.elapsed();
            lats.sort_unstable();
            (lats, dur, stats_out)
        }
    };

    let strict = std::env::var("FORT_A10_REQUIRE_LOCAL_LIMITS").as_deref() == Ok("1");
    assert!(!strict || full, "A10 local qualification requires the full 32 GiB fixture");
    let mut passing = 0;
    let pairs = if full { 3 } else { 1 };
    for pair in 1..=pairs {
        println!("A10 repetition={pair}");
        // Pair 1: A/B, Pair 2: B/A.
        let (b1, bd1, _) = run_arm(false).await;
        let (p1, pd1, st1) = run_arm(true).await;
        let (p2, pd2, st2) = run_arm(true).await;
        let (b2, bd2, _) = run_arm(false).await;

        assert_eq!(classify_post_audit_window(61, 60, 24, 18, true), PostAuditOutcome::LateRejected);
        assert_eq!(classify_post_audit_window(30, 60, 17, 18, true), PostAuditOutcome::Unassessed);

        let report = |label: &str, bl: &[u64], bd: Duration, pl: &[u64], pd: Duration, st: fort_node::PostPipelineStats| {
            let bp99 = nearest_rank_percentile_u64(bl, 99) as f64;
            let pp99 = nearest_rank_percentile_u64(pl, 99) as f64;
            let btps = arm_blocks as f64 / bd.as_secs_f64();
            let ptps = arm_blocks as f64 / pd.as_secs_f64();
            let d_p99 = ((pp99 - bp99) / bp99) * 100.0;
            let d_tps = ((btps - ptps) / btps) * 100.0;
            println!(
                "[V046-A10] {label}: base_p99_us={} post_p99_us={} delta={d_p99:+.2}% | base_tps={btps:.2} post_tps={ptps:.2} loss={d_tps:+.2}% | max_queue_wait_us={} worst_verify_us={} p99_verify_us={} accepted={}",
                bp99 as u64, pp99 as u64, st.max_queue_wait_us, st.worst_verify_us, st.p99_verify_us, st.accepted
            );
            // Compare unrounded times. Never mask a regression by averaging arms.
            bp99 > 0.0 && pp99 * 100.0 <= bp99 * 105.0
                && bd.as_nanos() * 100 >= pd.as_nanos() * 98
                && st.late_rejected == 0 && st.invalid == 0 && st.unassessed == 0
        };
        passing += usize::from(report("AB", &b1, bd1, &p1, pd1, st1.unwrap()));
        passing += usize::from(report("BA", &b2, bd2, &p2, pd2, st2.unwrap()));
    }
    println!("[V046-A10] passing={passing}/{} full={full} independent_hosts=false", 2*pairs);
    if strict {
        assert_eq!(passing, 2*pairs, "one or more A10 arms exceeded a local limit");
    }
    println!("[V046-A10] FUNCTIONAL: distinct 32-region SHAKE256 cold-reads enforced, duplicate rejected, active follower catch-up, LateRejected/Unassessed verified | GATE=OPEN (sustained multi-host WAN/HDD soak & <=+5%/<=+2% compliance remain OPEN)");
    drop(rf);
}

// ================================================================================================
// A09: Non-sparse streaming octary sector (16 MiB default, FULL 32 GiB when FORT_A09_FULL_32GIB=1),
//      F_NOCACHE cold reads, distinct-32-region audits, isolated/0.1%/1% loss, 1-sided 95% bound!
// ================================================================================================
struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn r6_a09_full_32gib_nonsparse_sector_cold_reads_and_bounds() {
    let full_32gib = std::env::var("FORT_A09_FULL_32GIB").as_deref() == Ok("1");
    let num_regions: usize = if full_32gib { 8_388_608 } else { 4_096 };
    let total_bytes: u64 = (num_regions as u64) * 4096;
    let path = tmp_path(if full_32gib { "a09-32gib" } else { "a09-16mib" }, "sector");
    let f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    let _guard = TempFileGuard(path.clone());

    let t_write = Instant::now();
    let zero_l2 = octary_hash8(&[octary_hash8(&[[0u8; 32]; 8]); 8]);
    let mut lvl2 = Vec::with_capacity(2 * num_regions);
    {
        // Write 100% non-sparse deterministic content in 4 MiB chunks (1,024 regions/chunk).
        let chunk_regions = 1024usize;
        let mut buf = vec![0u8; chunk_regions * 4096];
        let mut off = 0u64;
        for base_r in (0..num_regions).step_by(chunk_regions) {
            for r in 0..chunk_regions {
                let ri = (base_r + r) as u64;
                let seed_bytes = ri.to_le_bytes();
                let reg = &mut buf[r * 4096..(r + 1) * 4096];
                for j in (0..4096).step_by(8) {
                    reg[j..j + 8].copy_from_slice(&seed_bytes);
                }
                // Compute level-2 pair for streaming octary tree (only 512 MiB for full 32 GiB).
                let mut l1 = [[0u8; 32]; 16];
                for g in 0..16usize {
                    let mut ch = [[0u8; 32]; 8];
                    for c in 0..8usize {
                        let s = (g * 8 + c) * 32;
                        ch[c].copy_from_slice(&reg[s..s + 32]);
                    }
                    l1[g] = octary_hash8(&ch);
                }
                let mut sub0 = [[0u8; 32]; 8];
                let mut sub1 = [[0u8; 32]; 8];
                sub0.copy_from_slice(&l1[0..8]);
                sub1.copy_from_slice(&l1[8..16]);
                lvl2.push(octary_hash8(&sub0));
                lvl2.push(octary_hash8(&sub1));
            }
            f.write_all_at(&buf, off).unwrap();
            off += buf.len() as u64;
        }
        f.sync_all().unwrap();
    }
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.len(), total_bytes);
    assert!(meta.blocks() * 512 >= total_bytes, "sector MUST be 100% non-sparse on disk");
    let write_s = t_write.elapsed().as_secs_f64();

    // Compute root from lvl2 upper levels (keep levels minimal).
    let mut cur = lvl2;
    let mut z = zero_l2;
    for _ in 2..9 {
        let mut next = Vec::with_capacity((cur.len() + 7) / 8);
        for chunk in cur.chunks(8) {
            let mut ch = [z; 8];
            for (i, h) in chunk.iter().enumerate() {
                ch[i] = *h;
            }
            next.push(octary_hash8(&ch));
        }
        z = octary_hash8(&[z; 8]);
        cur = next;
    }
    let mut root_ch = [z; 8];
    for (i, h) in cur.iter().enumerate().take(8) {
        root_ch[i] = *h;
    }
    let comm_r = octary_hash8(&root_ch);

    // Cold reads with F_NOCACHE on macOS.
    let rf = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
        }
        unsafe {
            assert_eq!(fcntl(rf.as_raw_fd(), 48 /* F_NOCACHE */, 1), 0);
        }
    }

    let trials = if full_32gib { 100u64 } else { 24u64 };
    let mut lats = Vec::with_capacity(trials as usize);
    // A short read and any changed word, including the tail, must fail the same reader.
    let verify_region = |ri: u32| -> std::io::Result<bool> {
        let mut reg_buf = [0u8; 4096];
        rf.read_exact_at(&mut reg_buf, u64::from(ri) * 4096)?;
        let expected = u64::from(ri).to_le_bytes();
        Ok(reg_buf.chunks_exact(8).all(|word| word == expected))
    };
    let mask = (num_regions as u32) - 1;
    let started = Instant::now();
    for ep in 1..=trials {
        let seed = post_h("challenge", &ep.to_le_bytes());
        let idxs = derive_fip107_region_indices(&seed, mask).unwrap();
        let t0 = Instant::now();
        for &ri in &idxs {
            assert!(verify_region(ri).unwrap());
        }
        lats.push(t0.elapsed().as_micros() as u64);
    }
    lats.sort_unstable();

    println!("read_trials={trials} elapsed_us={} field_sector_hours=0 valid_field_windows=0", started.elapsed().as_micros());
    // Exact one-sided 95% Clopper-Pearson upper bound for 0 failures in N trials: 1 - 0.05^(1/N).
    let ub_95 = 1.0 - 0.05_f64.powf(1.0 / (trials as f64));
    assert_eq!(
        classify_post_audit_window(30, 60, 17, 18, true),
        PostAuditOutcome::Unassessed,
        "correlated outage must classify Unassessed"
    );

    // Check deterministic sampling detection across isolated (1 region), 0.1%, and 1% loss sets.
    let one_loss: BTreeSet<u32> = [1234u32].into_iter().collect();
    let sample_corrupt = |count: usize, tag: &[u8]| -> BTreeSet<u32> {
        let mut s = BTreeSet::new();
        let mut h = Shake256::default();
        h.update(tag);
        let mut xof = h.finalize_xof();
        let mut w = [0u8; 4];
        while s.len() < count {
            xof.read(&mut w);
            s.insert(u32::from_le_bytes(w) & mask);
        }
        s
    };
    let loss_01 = sample_corrupt((num_regions + 999) / 1000, b"fort:v046:a09:loss-0.1");
    let loss_1 = sample_corrupt((num_regions + 99) / 100, b"fort:v046:a09:loss-1.0");
    let first_hit = |set: &BTreeSet<u32>| -> Option<u64> {
        for ep in 1001..=1024u64 {
            let seed = post_h("challenge", &ep.to_le_bytes());
            let idxs = derive_fip107_region_indices(&seed, mask).unwrap();
            if idxs.iter().any(|ri| set.contains(ri)) {
                return Some(ep - 1000);
            }
        }
        None
    };
    let h_one = first_hit(&one_loss);
    let h_01 = first_hit(&loss_01);
    let h_1 = first_hit(&loss_1);
    assert!(h_1.is_some(), "1% random loss must be detected within 24 fresh audits");

    let last = mask;
    assert!(verify_region(last).unwrap());
    f.write_all_at(&[0xff], total_bytes - 1).unwrap();
    f.sync_all().unwrap();
    assert!(!verify_region(last).unwrap());
    f.set_len(total_bytes - 1).unwrap();
    f.sync_all().unwrap();
    assert_eq!(verify_region(last).unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
    println!("A09 verified_bytes={} tail_corruption=detected truncation=detected fixture_root={}",
             trials * 32 * 4096, hex::encode(comm_r));
    println!(
        "[V046-A09] PASS: mode={} bytes={} blocks={} write_s={write_s:.2} trials={trials} local_read_failures=0 read32_p50_us={} read32_p95_us={} read32_p99_us={} per_read_round_95_ub={:.4}% (ideal target <0.001% needs 299,572 sector-hrs/class) hit_isolated={h_one:?} hit_0.1pct={h_01:?} hit_1pct={h_1:?} comm_r_prefix={} | GATE=OPEN (299,572+ healthy sector-hrs/class HDD/NVMe/WAN soak & independent PQ review remain OPEN)",
        if full_32gib { "FULL_32GIB" } else { "FAST_16MIB" },
        total_bytes,
        meta.blocks(),
        nearest_rank_percentile_u64(&lats, 50),
        nearest_rank_percentile_u64(&lats, 95),
        nearest_rank_percentile_u64(&lats, 99),
        ub_95 * 100.0,
        hex::encode(&comm_r[..8]),
    );
}

#[test]
fn read_restarted_registry() {
    let Some(db) = std::env::var_os("FORT_REOPEN_DB") else { return };
    let ids: Vec<[u8; 32]> = std::env::var("FORT_REOPEN_IDS").unwrap().split(',')
        .map(|s| hex::decode(s).unwrap().try_into().unwrap()).collect();
    let engine = Fip106AdmissionEngine::new(Arc::new(SqliteStateProvider::open(PathBuf::from(db)).unwrap()));
    assert_eq!(engine.high_water_sector(&ids[0]).unwrap(), Some(44));
    assert_eq!(engine.credited_lineage_count().unwrap(), 1);
    for (id, expected) in ids[1..].iter().zip([
        Fip106SectorStatus::Retired, Fip106SectorStatus::Expired, Fip106SectorStatus::Active
    ]) {
        let entry = engine.get_entry(id).unwrap().unwrap();
        assert_eq!(entry.status, expected);
        assert!(engine.is_comm_r_reserved(&entry.record.comm_r).unwrap());
    }
    println!("registry-reopened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r13_packed_history_roundtrip() {
    use fort_node::packed::{decode_archive, decode_delta, encode_archive, DELTA_LIMIT};
    let width = if std::env::var_os("FORT_PACKED_STRESS").is_some() {
        100usize
    } else {
        4
    };
    let alice = ShieldedWallet::generate().unwrap();
    let bob = ShieldedWallet::generate().unwrap();
    let mut batch = StateWriteBatch::default();
    for i in 0..width {
        let (note, encrypted) = EncryptedNote::seal(
            &alice.payment_address(),
            1_000_000_000,
            NATIVE_FORT_ASSET_ID,
            format!("packed-{i}").as_bytes(),
        )
        .unwrap();
        batch.new_notes.push((note.commitment(), encrypted));
    }
    let make = || {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::v5_to_v6_at(1, false);
        cfg.proposer_shielded_address = Some(bob.payment_address());
        cfg.chain_id = 4099;
        cfg.genesis_hash = fort_node::default_genesis_hash(4099);
        let n = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        n.provider().commit_batch(batch.clone()).unwrap();
        n
    };
    let leader = make();
    let follower = make();
    let restored = make();
    for leaf in 0..width {
        let tx = build_shielded_tx(
            &leader,
            &alice,
            &bob,
            leaf as u64,
            1000,
            5_000_000,
            None,
            None,
            vec![],
            vec![],
            vec![],
            500_000,
        );
        leader.submit_tx(tx).unwrap();
    }
    let block = leader.produce_block_now().await.unwrap();
    assert_eq!(block.receipts.len(), width);
    assert!(block.receipts.iter().all(|r| r.success));
    let archive = fort_node::encode_archived_block_gz(&block).unwrap();
    let packed = encode_archive(block.clone()).unwrap();
    assert!(packed.len() < archive.len());
    let recovered = decode_archive(&packed).unwrap();
    assert_eq!(block, recovered);
    restored.apply_verified_block(recovered).await.unwrap();
    let server = fort_node::start_sync_server(leader.clone(), "127.0.0.1:0".parse().unwrap(), 16)
        .await
        .unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let get = |suffix: &str| {
        let url = format!(
            "http://{}/sync/delta?from_height=1&limit=1{suffix}",
            server.local_addr()
        );
        client.get(url.parse().unwrap())
    };
    let old = get("").await.unwrap();
    assert_eq!(old.status(), StatusCode::OK);
    let json = old.into_body().collect().await.unwrap().to_bytes();
    let legacy: fort_node::DeltaSyncBundle = serde_json::from_slice(&json).unwrap();
    for arg in ["&format=unknown", "&format=packed-v1&format=json"] {
        assert_eq!(get(arg).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }
    let new = get("&format=packed-v1").await.unwrap();
    assert_eq!(new.status(), StatusCode::OK);
    let wire = new.into_body().collect().await.unwrap().to_bytes();
    assert!(wire.len() < json.len() && wire.len() <= DELTA_LIMIT);
    if width == 100 {
        assert!(json.len() > DELTA_LIMIT);
    }
    let delta = decode_delta(&wire).unwrap();
    let reverse = get("&to_height=1&limit=64&format=packed-v1").await.unwrap();
    let page = reverse.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(decode_delta(&page).unwrap().blocks, delta.blocks);
    assert!(delta.checkpoint.verify(4099, leader.genesis_hash()));
    assert_eq!(delta.blocks, legacy.blocks);
    assert_eq!(delta.blocks[0], block);
    follower
        .apply_verified_block(delta.blocks.into_iter().next().unwrap())
        .await
        .unwrap();
    assert_eq!(
        leader.state_roots().unwrap(),
        restored.state_roots().unwrap()
    );
    assert_eq!(
        leader.state_roots().unwrap(),
        follower.state_roots().unwrap()
    );
    assert!(decode_delta(&packed).is_err());
    assert!(decode_archive(&wire).is_err());
    for offset in [0, 8, 12, packed.len() - 1] {
        let mut corrupt = packed.clone();
        corrupt[offset] ^= 1;
        assert!(decode_archive(&corrupt).is_err());
    }
    assert!(decode_delta(&wire[..wire.len() - 1]).is_err());
    let mut trailing = wire.to_vec();
    trailing.push(0);
    assert!(decode_delta(&trailing).is_err());
    println!(
        "R13 {width} payments. JSON {} packed {}. Gzip {} packed archive {}. Roots match.",
        json.len(),
        wire.len(),
        archive.len(),
        packed.len()
    );
    // Independent SQLite readers, one operator-managed pool. This is a
    // simulated placement test, not ten independent fault domains.
    use fort_node::history::ShardedHistory;
    use fort_state::StateProvider;
    use std::fs;
    let base = tmp_path("tier", "test");
    fs::create_dir(&base).unwrap();
    let mounts: Vec<_> = (0..10).map(|i| {
        let p = base.join(format!("shard-{i}"));
        fs::create_dir(&p).unwrap();
        p
    }).collect();
    assert!(ShardedHistory::new(4099, vec![mounts[0].clone(); 10]).is_err());
    let tier = Arc::new(ShardedHistory::new(4099, mounts.clone()).unwrap());
    let bytes = serde_json::to_string(&block).unwrap();
    let mut db_used = Vec::new();
    let mut file_sizes = Vec::new();
    let used = |p: &PathBuf| {
        // SQLite releases pages for reuse. File length alone is a high-water mark.
        let header = fs::read(p).unwrap();
        let free = u32::from_be_bytes(header[36..40].try_into().unwrap()) as usize;
        let pg = u16::from_be_bytes(header[16..18].try_into().unwrap()) as usize;
        header.len() - free * (if pg == 1 {65536} else {pg})
    };
    {
        use fort_node::history::InlineHistory;
        use fort_state::provider::HistoryTier;
        let inline = Arc::new(InlineHistory(4099));
        let path = base.join("inline.db");
        let db = SqliteStateProvider::open_with_history(&path, Some(inline.clone())).unwrap();
        let mut meta = db.get_chain_meta().unwrap();
        meta.height = 17;
        meta.finalized_height = 1;
        db.commit_chain_meta(meta).unwrap();
        db.persist_block_and_receipts(1, &bytes, &[]).unwrap();
        let before = used(&path);
        assert_eq!(db.cool_history(16).unwrap(), Some(1));
        let after = used(&path);
        assert!(after < before);
        println!("R15 inline SQLite before={before} after={after}");
        drop(db);
        assert!(SqliteStateProvider::open_with_history(&path, Some(tier.clone())).is_err());
        let db=SqliteStateProvider::open_with_history(&path, Some(inline.clone())).unwrap();
        assert_eq!(db.load_persisted_block_json(1).unwrap().unwrap(), bytes);
        let mut damaged=inline.encode(1,&bytes).unwrap();
        assert!(inline.decode(2,&damaged).is_err());
        damaged[13]^=1;
        assert!(inline.decode(1,&damaged).is_err());
        assert_eq!(db.rehydrate_history().unwrap(),1);
        drop(db);
        let old=SqliteStateProvider::open(&path).unwrap();
        assert_eq!(old.load_persisted_block_json(1).unwrap().unwrap(), bytes);
    }
    let mut elapsed = vec![];
    for i in 0..3 {
        let path = base.join(format!("{i}.db"));
        let db = Arc::new(SqliteStateProvider::open_with_history(&path, Some(tier.clone())).unwrap());
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::v5_to_v6_at(1, false);
        cfg.chain_id = 4099;
        cfg.genesis_hash = fort_node::default_genesis_hash(4099);
        cfg.proposer_shielded_address = Some(bob.payment_address());
        let reader = FortNode::new(cfg, db.clone(), FortVm::with_defaults().unwrap());
        db.commit_batch(batch.clone()).unwrap();
        reader.apply_verified_block(block.clone()).await.unwrap();
        assert_eq!(db.cool_history(0).unwrap(), None);
        reader.record_finalized_head(1, block.header.block_hash());
        assert_eq!(db.cool_history(1).unwrap(), None);
        if i == 0 {
            fs::rename(&mounts[9], base.join("unavailable")).unwrap();
            assert!(db.cool_history(0).is_err());
            assert_eq!(db.load_persisted_block_json(1).unwrap().unwrap(),bytes);
            fs::rename(base.join("unavailable"), &mounts[9]).unwrap();
        }
        let before = used(&path);
        let now = Instant::now();
        assert_eq!(db.cool_history(0).unwrap(),Some(1));
        elapsed.push(now.elapsed().as_millis());
        assert_eq!(db.cool_history(0).unwrap(),None);
        db_used.push((before,used(&path)));
        file_sizes.push(fs::metadata(&path).unwrap().len());
        drop(reader);
        drop(db);
        assert!(SqliteStateProvider::open(&path).is_err());
        let reopened = SqliteStateProvider::open_with_history(&path,Some(tier.clone())).unwrap();
        assert_eq!(reopened.load_persisted_block_json(1).unwrap().unwrap(),bytes);
        assert_eq!(reopened.state_roots().unwrap(),leader.state_roots().unwrap());
        assert!(reopened.load_persisted_receipt_json(&block.receipts[0].tx_hash).unwrap().is_some());
    }
    let files:Vec<_> = mounts.iter().map(|dir| {
        let files = fs::read_dir(dir).unwrap().map(|r|r.unwrap().path()).collect::<Vec<_>>();
        assert_eq!(files.len(),1);
        files[0].clone()
    }).collect();
    let cold:u64 = files.iter().map(|p|fs::metadata(p).unwrap().len()).sum();
    assert_eq!(cold,10*packed.len().div_ceil(6) as u64);
    let path = base.join("0.db");
    let db = SqliteStateProvider::open_with_history(&path,Some(tier.clone())).unwrap();
    let saved = fs::read(&files[0]).unwrap();
    fs::write(&files[0],vec![0; saved.len()]).unwrap();
    for f in &files[1..4] { fs::remove_file(f).unwrap(); }
    let now = Instant::now();
    let rebuilt = db.load_persisted_block_json(1).unwrap().unwrap();
    let recovered_ms = now.elapsed().as_millis();
    assert_eq!(rebuilt,bytes);
    let fresh = make();
    fresh.apply_verified_block(serde_json::from_str(&rebuilt).unwrap()).await.unwrap();
    assert_eq!(fresh.state_roots().unwrap(),leader.state_roots().unwrap());
    fs::remove_file(&files[4]).unwrap();
    assert!(db.load_persisted_block_json(1).is_err());
    assert!(db.rehydrate_history().is_err());
    fs::write(&files[0], saved).unwrap();
    assert_eq!(db.rehydrate_history().unwrap(),1);
    drop(db);
    let legacy = SqliteStateProvider::open(&path).unwrap();
    assert_eq!(legacy.load_persisted_block_json(1).unwrap().unwrap(),bytes);
    drop(legacy);
    println!("R15 payments={width} JSONblock={} cold={cold} db_used={db_used:?} files={file_sizes:?} convert_ms={elapsed:?} recover_ms={recovered_ms}",bytes.len());
    fs::remove_dir_all(base).unwrap();
    server.shutdown().await;
}
