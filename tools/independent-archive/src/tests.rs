use super::*;
use fort_crypto::{
    compute_value_commitment, random_bytes, Address, EncryptedNote, PqKeypair, ShieldedWallet,
    SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    FinalityCertificate, FortNode, NodeConfig, ShieldedTxBody, StateKey, TxBody, TxEnvelope,
    TxKind, TxWitness,
};
use fort_state::{MemoryStateProvider, StateWriteBatch};
use fort_vm::FortVm;
use std::{sync::Arc, time::Instant};
// Timing instrumentation is confined to the synthetic wallet harness.
// No wallet inputs are logged. Sample only the actual prover call here.
thread_local! {
 static PROVER_US:std::cell::Cell<u128>=const{std::cell::Cell::new(0)};
}
fn distribution(label: &str, mut values: Vec<u128>) {
    values.sort_unstable();
    let n = values.len();
    eprintln!(
        "stage={label} n={n} total_us={} median_us={} p95_us={} max_us={}",
        values.iter().sum::<u128>(),
        values[(n - 1) / 2],
        values[(n * 95).div_ceil(100) - 1],
        values[n - 1]
    );
}
fn make_payment(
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
    let (out0, enc0) = EncryptedNote::seal(
        &to.payment_address(),
        send_value,
        NATIVE_FORT_ASSET_ID,
        b"v046",
    )
    .unwrap();
    let (out1, enc1) = EncryptedNote::seal(
        &wallet.payment_address(),
        change,
        NATIVE_FORT_ASSET_ID,
        b"chg",
    )
    .unwrap();
    let val_blinding = random_bytes::<32>().unwrap();
    let val_cm = compute_value_commitment(0, &val_blinding);
    let scope_addr = target_contract.unwrap_or(Address::ZERO);
    let salt = random_bytes::<32>().unwrap();
    let caller_tag = wallet.derive_caller_tag(&scope_addr, Some(salt));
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

    let spends = [SpendWitness::real(spend_note, path0), dummy_sw];
    let outputs = [out0, out1];
    let t = Instant::now();
    let proof = StarkShieldedEngine::prove(
        wallet,
        &spends,
        &outputs,
        0,
        &val_blinding,
        Some(salt),
        &pub_inputs,
    )
    .unwrap();
    PROVER_US.set(t.elapsed().as_micros());
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}

#[test]
fn invalid_ranges_and_proof_types() {
    let trust = Trust {
        prior_height: u64::MAX,
        prior_block: [0; 32],
        prior_timestamp_ms: 0,
        end_height: 0,
        end_block: [0; 32],
        end_manifest: [0; 32],
        roster: [Address::ZERO; 3],
        tip_pin: [0; 32],
    };
    assert!(trust.count().is_err());
    assert!(verify(&trust, Digest::ZERO, &[]).is_err());
    let mut bad = [0; INPUT_LEN];
    bad[INPUT_LEN - 1] = 2;
    assert!(decode(&bad).is_err());
    assert!(wire().deserialize::<Receipt>(&[0; 4]).is_err());
}
#[tokio::test]
async fn independent() -> Result<()> {
    let n = std::env::var("FORT_PAYMENTS")
        .unwrap_or_else(|_| "4".into())
        .parse::<usize>()?;
    ensure!((1..=MAX_ROWS).contains(&n));
    let start = Instant::now();
    let mut seed = StateWriteBatch::default();
    let mut wallets = vec![];
    for _ in 0..n {
        let from = ShieldedWallet::generate()?;
        let to = ShieldedWallet::generate()?;
        let (note, encrypted) = EncryptedNote::seal(
            &from.payment_address(),
            1_000_000_000,
            NATIVE_FORT_ASSET_ID,
            b"sender",
        )?;
        seed.new_notes.push((note.commitment(), encrypted));
        wallets.push((from, to));
    }
    let operator = ShieldedWallet::generate()?;
    let make = || {
        let mut cfg = NodeConfig::shared_network_default().unwrap();
        cfg.protocol_schedule = fort_node::ProtocolSchedule::v5_to_v6_at(1, false);
        cfg.proposer_shielded_address = Some(operator.payment_address());
        cfg.chain_id = LAB;
        cfg.genesis_hash = default_genesis_hash(LAB);
        let node = FortNode::new(
            cfg,
            Arc::new(MemoryStateProvider::new()),
            FortVm::with_defaults().unwrap(),
        );
        node.provider().commit_batch(seed.clone()).unwrap();
        node
    };
    let leader = make();
    let replica = make();
    let third = make();
    let mut checkpoints = vec![];
    let mut owners = std::collections::HashMap::new();
    let mut blocks = vec![];
    let mut original = 0;
    let mut prove_us = vec![];
    let mut verify_us = vec![];
    let mut raw_proofs = 0usize;
    let width = if n <= 8 { 2 } else { 128 };
    for i in 0..n {
        let (from, to) = &wallets[i];
        let tx = make_payment(
            &leader,
            from,
            to,
            i as u64,
            1000 + i as u128,
            3_000_000,
            None,
            None,
            vec![],
            vec![],
            vec![],
            300_000,
        );
        prove_us.push(PROVER_US.get());
        let TxWitness::Shielded(ref proof) = tx.witness else {
            unreachable!()
        };
        let inputs = tx
            .body
            .shielded_public_inputs(leader.genesis_hash())
            .unwrap()
            .to_stark_inputs()?;
        let t = Instant::now();
        fort_zk::verify_shielded_stark(&proof.stark_proof, &inputs).map_err(anyhow::Error::msg)?;
        verify_us.push(t.elapsed().as_micros());
        ensure!(cached::verify(&proof.stark_proof, inputs.clone()));
        if i < 2 {
            let mut altered = inputs;
            altered.has_disclosed_value = !altered.has_disclosed_value;
            ensure!(fort_zk::verify_shielded_stark(&proof.stark_proof, &altered).is_err());
            ensure!(!cached::verify(&proof.stark_proof, altered));
            ensure!(!cached::verify(
                &[],
                tx.body
                    .shielded_public_inputs(leader.genesis_hash())
                    .unwrap()
                    .to_stark_inputs()?
            ));
        }
        raw_proofs += proof.stark_proof.len();
        assert!(owners.insert(tx.body.tx_hash(), i).is_none());
        leader.submit_tx(tx)?;
        if (i + 1) % width == 0 || i + 1 == n {
            let block = leader.produce_block_now().await?;
            ensure!(block.txs.len() == i % width + 1 && block.receipts.iter().all(|r| r.success));
            replica.apply_verified_block(block.clone()).await?;
            assert_eq!(replica.state_roots()?, leader.state_roots()?);
            third.apply_verified_block(block.clone()).await?;
            let cp = leader.signed_checkpoint()?;
            let cert = FinalityCertificate {
                chain_id: LAB,
                genesis_hash: leader.genesis_hash(),
                height: cp.height,
                block_hash: cp.block_hash,
                roots: cp.roots.clone(),
                manifest_hash: cp.manifest_hash,
                attestations: vec![cp, replica.signed_checkpoint()?, third.signed_checkpoint()?],
            };
            checkpoints.push(cert);
            original += fort_node::packed::encode_archive(block.clone())?.len();
            blocks.push(block);
            eprintln!("replayed payments={} elapsed={:?}", i + 1, start.elapsed());
        }
    }
    distribution("wallet_prove", prove_us);
    distribution("native_verify", verify_us);
    eprintln!("individual_proof_bytes={raw_proofs}");
    let cp = leader.signed_checkpoint()?;
    let keys = [
        leader.validator_key(),
        replica.validator_key(),
        third.validator_key(),
    ];
    let cert = checkpoints.pop().context("missing terminal certificate")?;
    let trust = Trust {
        prior_height: 0,
        prior_block: [0; 32],
        prior_timestamp_ms: 0,
        end_height: cp.height,
        end_block: cp.block_hash,
        end_manifest: cp.manifest_hash,
        roster: keys.map(|k| k.address()),
        tip_pin: pin_tips(&blocks)?,
    };
    let now = Instant::now();
    let p = prepare(&trust, &blocks, &cert)?;
    let (_, expected, rest) = inspect(&trust, &p.history)?;
    ensure!(p.journal == expected && rest.is_empty() && p.count() == n);
    let preflight = now.elapsed();
    let start_cold = Instant::now();
    let plan = genesis::candidate(&p, &trust, &seed.new_notes, &checkpoints)?;
    eprintln!("genesis preflight charged_before_seal={} seal_allowance={} transition_us={} height={} pin={}",plan.charged_before_receipt(),plan.allowance(),start_cold.elapsed().as_micros(),trust.end_height,hex::encode(plan.pin()));
    ensure!(plan.calibrate(Digest::ZERO, &[]).is_err());
    genesis::check_fixture(&plan, &leader.provider().export_snapshot()?)?;
    if n > 1 {
        let mut swapped = seed.new_notes.clone();
        swapped.swap(0, 1);
        ensure!(genesis::candidate(&p, &trust, &swapped, &checkpoints).is_err());
    }
    if !checkpoints.is_empty() {
        let mut broken = checkpoints.clone();
        broken[0].attestations[0].signature[0] ^= 1;
        ensure!(genesis::candidate(&p, &trust, &seed.new_notes, &broken).is_err());
        ensure!(genesis::candidate(&p, &trust, &seed.new_notes, &checkpoints[1..]).is_err());
    }
    use fort_node::archive_reader::{ArchiveHead, BoundedReader};
    let dir = std::env::temp_dir().join(hex::encode(random_bytes::<16>()?));
    std::fs::create_dir(&dir)?;
    let mut head = ArchiveHead::new(LAB, default_genesis_hash(LAB));
    for b in &blocks {
        head.append_verified(
            &dir,
            b.header.height,
            &fort_node::packed::encode_archive(b.clone())?,
        )?;
    }
    let pin = ArchiveHead::open(
        LAB,
        default_genesis_hash(LAB),
        head.height(),
        head.digest(),
        &head.encode(),
    )?;
    let mut raw_reader = BoundedReader::new(pin, dir.clone(), 256 * 1024)?;
    let hist = read_originals(&mut raw_reader, &trust, &cert)?;
    ensure!(raw_reader.cached_bytes() <= 256 * 1024 && raw_reader.cached_count() <= 16);
    eprintln!(
        "wallet original readback cache={} cap=262144",
        raw_reader.cached_bytes()
    );
    std::fs::remove_dir_all(dir)?;
    if let Some(dir) = std::env::var_os("FORT_SYNTHETIC_EXPORT") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir(&dir)?;
        std::fs::write(
            dir.join("genesis.json"),
            serde_json::to_vec(&seed.new_notes)?,
        )?;
        std::fs::write(dir.join("earlier.json"), serde_json::to_vec(&checkpoints)?)?;
        std::fs::write(dir.join("pins.json"), serde_json::to_vec(&trust)?)?;
        std::fs::write(dir.join("certificate.json"), serde_json::to_vec(&cert)?)?;
        for b in &blocks {
            std::fs::write(
                dir.join(format!("{}.fort", b.header.height)),
                fort_node::packed::encode_archive(b.clone())?,
            )?;
        }
    }
    let recover = |history: &CheckedHistory| -> Result<()> {
        let mut owners = owners.clone();
        for record in &history.blocks {
            for tx in &record.payments {
                let i = owners.remove(&tx.tx_hash()).unwrap();
                let s = validate_record(tx)?;
                for (j, wallet, value) in [
                    (0, &wallets[i].1, 1000 + i as u128),
                    (
                        1,
                        &wallets[i].0,
                        1_000_000_000 - 3_000_000 - 1000 - i as u128,
                    ),
                ] {
                    assert_eq!(
                        wallet
                            .try_open_note(&s.output_commitments[j], &s.encrypted_notes[j])
                            .unwrap()
                            .value,
                        value
                    );
                }
            }
        }
        ensure!(owners.is_empty());
        Ok(())
    };
    recover(&hist)?;
    eprintln!("senders={n} blocks={} recovered={} original_packed={} input={} history={} charged_before_receipt={} receipt_allowance={} native={:?}",blocks.len(),n*2,original,p.input_bytes(),p.history_bytes(),p.history_bytes()+FRAME_OVERHEAD,p.remaining_receipt_bytes(),preflight);
    if n >= 128 {
        ensure!(p.remaining_receipt_bytes() > 0)
    }
    let mut wrong = trust.clone();
    wrong.tip_pin[0] ^= 1;
    assert!(inspect(&wrong, &p.history).is_err());
    wrong = trust.clone();
    wrong.end_manifest[0] ^= 1;
    assert!(inspect(&wrong, &p.history).is_err());
    wrong = trust.clone();
    wrong.roster[0] = wrong.roster[1];
    assert!(inspect(&wrong, &p.history).is_err());
    wrong = trust.clone();
    wrong.prior_block[1] ^= 1;
    assert!(inspect(&wrong, &p.history).is_err());
    for pos in [0, 8, 12, 16, p.history.len() - 1, p.history.len() - 500] {
        let mut altered = p.history.clone();
        altered[pos] ^= 4;
        assert!(inspect(&trust, &altered).is_err());
    }
    assert!(inspect(&trust, &p.history[..p.history.len() - 1]).is_err());
    assert!(verify(&trust, Digest::ZERO, &p.history).is_err());
    let mut bad = p.history.clone();
    bad.extend([0; 32]);
    assert!(verify(&trust, Digest::ZERO, &bad).is_err());
    if n > 1 {
        blocks[0].witnesses.swap(0, 1);
        assert!(prepare(&trust, &blocks, &cert).is_err());
        blocks[0].witnesses.swap(0, 1);
    }
    let TxWitness::Shielded(first) = &mut blocks[0].witnesses[0] else {
        panic!()
    };
    first.stark_proof[10] ^= 4;
    assert!(prepare(&trust, &blocks, &cert).is_err());
    #[cfg(feature = "prove")]
    if let Ok(path) = std::env::var("FORT_GUEST_ELF") {
        let user = std::fs::read(path)?;
        let (_, id) = local::image(&user)?;
        let exe = std::path::PathBuf::from(std::env::var("FORT_R0VM")?);
        let runner = local::Runner::new(&exe, &user, id)?;
        assert!(local::Runner::new(&exe, &user, Digest::ZERO).is_err());
        let start = Instant::now();
        let cycles = runner.execute(&p)?;
        eprintln!(
            "guest executed image={id} cycles={cycles} elapsed={:?}",
            start.elapsed()
        );
        if std::env::var("FORT_PROVE").as_deref() == Ok("yes") {
            let start = Instant::now();
            let receipt = runner.prove(&p)?;
            let encoded = wire().serialize(&receipt)?;
            let size = encoded.len();
            let proving = start.elapsed();
            let check = Instant::now();
            let decoded: Receipt = wire().deserialize(&encoded)?;
            check_seal(id, p.journal, &decoded)?;
            eprintln!(
                "cold receipt verification_us={}",
                check.elapsed().as_micros()
            );
            let bundle = plan.calibrate(id, &encoded)?;
            genesis::check_calibration(plan.pin(), id, trust.end_height, &bundle)?;
            ensure!(genesis::check_calibration(
                plan.pin(),
                Digest::ZERO,
                trust.end_height,
                &bundle
            )
            .is_err());
            let mut broken = bundle.clone();
            *broken.last_mut().unwrap() ^= 1;
            ensure!(genesis::check_calibration(plan.pin(), id, trust.end_height, &broken).is_err());
            if size <= plan.allowance() {
                let out = plan.finish(id, &receipt)?;
                let replayed = genesis::replay(plan.pin(), id, trust.end_height, &out)?;
                ensure!(replayed.state.compute_manifest_hash(&cert.roots) == cert.manifest_hash);
                recover(&replayed.history)?;
                eprintln!(
                    "verified cold replay charged={} payments={n}",
                    out.len() + genesis::EXTRA
                );
            } else {
                ensure!(plan.finish(id, &receipt).is_err());
                ensure!(genesis::replay(plan.pin(), id, trust.end_height, &bundle).is_err());
                eprintln!(
                    "cold calibration verified, over budget, charged={}",
                    bundle.len() + genesis::EXTRA
                );
            }
            let mut changed = p.journal;
            changed[0] ^= 1;
            ensure!(check_seal(id, changed, &decoded).is_err());
            let mut wrong_id: [u8; 32] = id.into();
            wrong_id[0] ^= 1;
            ensure!(check_seal(wrong_id.into(), p.journal, &decoded).is_err());
            if let Some(dir) = std::env::var_os("FORT_SYNTHETIC_EXPORT") {
                use std::io::Write;
                let mut out = std::fs::File::options()
                    .create_new(true)
                    .write(true)
                    .open(std::path::PathBuf::from(dir).join("calibration.receipt"))?;
                out.write_all(&encoded)?;
                out.sync_all()?;
            }
            eprintln!("verified succinct receipt={} elapsed={:?}", size, proving);
            if size > p.remaining_receipt_bytes() {
                assert!(p.finish(&trust, id, &receipt).is_err());
                ensure!(n <= 2, "real receipt exceeds this segment budget");
                eprintln!("small receipt calibration only, over-budget frame rejected");
                return Ok(());
            }
            let frame = p.finish(&trust, id, &receipt)?;
            assert!(verify(&trust, Digest::ZERO, &frame).is_err());
            let mut broken = frame.clone();
            *broken.last_mut().unwrap() ^= 1;
            assert!(verify(&trust, id, &broken).is_err());
            let mut extra = frame.clone();
            extra.push(0);
            assert!(verify(&trust, id, &extra).is_err());

            let dir = std::env::temp_dir().join(hex::encode(random_bytes::<16>()?));
            std::fs::create_dir(&dir)?;
            let mut head = ArchiveHead::new(LAB, default_genesis_hash(LAB));
            head.append_verified(&dir, 1, &frame)?;
            for _ in 0..3 {
                let pin = ArchiveHead::open(
                    LAB,
                    default_genesis_hash(LAB),
                    1,
                    head.digest(),
                    &head.encode(),
                )?;
                let mut reader = BoundedReader::new(pin, dir.clone(), 256 * 1024)?;
                let read = read_wallet_segment(&mut reader, 1, &trust, id)?;
                assert_eq!(read.finality, cert);
                assert!(reader.cached_bytes() <= 256 * 1024);
            }
            std::fs::remove_dir_all(dir)?;
            eprintln!(
                "verified complete charged_bytes={} readers=3",
                frame.len() + FRAME_OVERHEAD
            );
        }
    }
    Ok(())
}

/// Sustained local pipeline with three independent SQLite stores and three
/// separately signed checkpoints. Serial execution, no RPC, no slot pacing.
#[tokio::test]
#[ignore = "explicit load test with 3 temporary databases"]
async fn sustained_v6() -> Result<()> {
    use fort_node::history::InlineHistory;
    use fort_state::{SqliteStateProvider, StateProvider};
    use std::fs;
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(hex::encode(random_bytes::<16>()?));
    fs::create_dir(&dir)?;
    let _clean = Scratch(dir.clone());
    let width = 32;
    let rounds = std::env::var("FORT_ROUNDS")
        .unwrap_or_else(|_| "40".into())
        .parse::<usize>()?;
    ensure!((1..=128).contains(&rounds));
    let mut wallets = vec![];
    let mut seed = StateWriteBatch::default();
    for _ in 0..rounds * width {
        let from = ShieldedWallet::generate()?;
        let to = ShieldedWallet::generate()?;
        let (note, enc) = EncryptedNote::seal(
            &from.payment_address(),
            1_000_000_000,
            NATIVE_FORT_ASSET_ID,
            b"load",
        )?;
        seed.new_notes.push((note.commitment(), enc));
        wallets.push((from, to));
    }
    let keys = (0..3)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65))
        .collect::<Result<Vec<_>>>()?;
    let roster = keys.iter().map(|k| k.address()).collect::<Vec<_>>();
    let pay = ShieldedWallet::generate()?;
    let mut nodes = vec![];
    let mut stores = vec![];
    for (i, key) in keys.into_iter().enumerate() {
        let mut cfg = NodeConfig::shared_network_default()?;
        cfg.protocol_schedule = fort_node::ProtocolSchedule::v5_to_v6_at(1, false);
        cfg.chain_id = LAB;
        cfg.genesis_hash = default_genesis_hash(LAB);
        cfg.validator_key = key;
        cfg.trusted_validators = roster.clone();
        cfg.proposer_shielded_address = Some(pay.payment_address());
        let path = dir.join(format!("node{i}.db"));
        let db = Arc::new(SqliteStateProvider::open_with_history(
            &path,
            Some(Arc::new(InlineHistory(LAB))),
        )?);
        let node = FortNode::new(cfg, db.clone(), FortVm::with_defaults()?);
        db.commit_batch(seed.clone())?;
        nodes.push(node);
        stores.push(db);
    }
    let size = || -> Result<u64> {
        let mut sum = 0;
        for f in fs::read_dir(&dir)? {
            let f = f?;
            if f.file_name().to_string_lossy().starts_with("node0.db") {
                sum += f.metadata()?.len();
            }
        }
        Ok(sum)
    };
    // Store every input for a fresh V6 verifier. Include the initial funded
    // notes, fixture rules, every proof, all receipts and every signed checkpoint.
    use fort_node::archive_reader::{ArchiveHead, BoundedReader};
    let archive = dir.join("objects");
    fs::create_dir(&archive)?;
    let mut head = ArchiveHead::new(LAB, default_genesis_hash(LAB));
    let boot = compress(&serde_json::to_vec(&(
        LAB,
        default_genesis_hash(LAB),
        1u64,
        roster.clone(),
        &seed.new_notes,
    ))?)?;
    head.append_verified(&archive, 1, &boot)?;
    let boot_len = boot.len();
    drop(boot);
    drop(seed);
    let initial = size()?;
    let mut times = vec![];
    let mut frames = 0usize;
    let mut certificates = 0usize;
    let mut cooled = 0;
    let start = Instant::now();
    for r in 0..rounds {
        let step = Instant::now();
        for i in r * width..(r + 1) * width {
            let (from, to) = &wallets[i];
            let tx = make_payment(
                &nodes[0],
                from,
                to,
                i as u64,
                1000 + i as u128,
                3_000_000,
                None,
                None,
                vec![],
                vec![],
                vec![],
                300_000,
            );
            nodes[0].submit_tx(tx)?;
        }
        let send_ms = step.elapsed().as_millis();
        let block = nodes[0].produce_block_now().await?;
        ensure!(block.txs.len() == width && block.receipts.iter().all(|r| r.success));
        ensure!(block.header.protocol_version == 6 && block.header.verify_proposer_sig());
        let raw = fort_node::packed::encode_archive(block)?;
        frames += raw.len();
        for node in &nodes[1..] {
            node.apply_verified_block(fort_node::packed::decode_archive(&raw)?)
                .await?;
            ensure!(node.state_roots()? == nodes[0].state_roots()?);
        }
        let votes = nodes
            .iter()
            .map(|n| n.signed_checkpoint())
            .collect::<Result<Vec<_>>>()?;
        let cp = &votes[0];
        let cert = FinalityCertificate {
            chain_id: LAB,
            genesis_hash: default_genesis_hash(LAB),
            height: cp.height,
            block_hash: cp.block_hash,
            roots: cp.roots.clone(),
            manifest_hash: cp.manifest_hash,
            attestations: votes,
        };
        cert.check_quorum(LAB, default_genesis_hash(LAB), Some(&roster), 3)
            .map_err(anyhow::Error::msg)?;
        let packed_cert = compress(&serde_json::to_vec(&cert)?)?;
        certificates += packed_cert.len();
        let mut entry = (packed_cert.len() as u32).to_le_bytes().to_vec();
        entry.extend(packed_cert);
        entry.extend(raw);
        head.append_verified(&archive, r as u64 + 2, &entry)?;
        for (node, db) in nodes.iter().zip(&stores) {
            node.record_finality_certificate(cert.clone())?;
            if db.cool_history(16)?.is_some() {
                cooled += 1;
            }
        }
        let ms = step.elapsed().as_millis();
        times.push(ms);
        eprintln!(
            "height={} payments={} wallet_ms={send_ms} step_ms={ms} elapsed_ms={} db_sidecars={}",
            r + 1,
            width * (r + 1),
            start.elapsed().as_millis(),
            size()?
        );
    }
    let elapsed = start.elapsed().as_secs_f64();
    ensure!(cooled == 3 * rounds.saturating_sub(16));
    times.sort();
    let n = rounds * width;
    eprintln!("local_v6 paid={n} rounds={rounds} verified_votes={} wall_seconds={elapsed:.3} tps={:.3} p50_ms={} p95_ms={} max_ms={} packed={frames} certificates={certificates} db_before={initial} db_after={} cooled_per_store={}",rounds*3,n as f64/elapsed,times[(rounds-1)/2],times[(95*rounds).div_ceil(100)-1],times.last().unwrap(),size()?,cooled/3);
    let last = nodes[0].signed_checkpoint()?;
    let pin = head.digest();
    fs::write(archive.join("head"), head.encode())?;
    drop(head);
    drop(nodes);
    drop(stores);
    drop(wallets);
    drop(pay);
    let mut bytes = 0u64;
    for f in fs::read_dir(&archive)? {
        let f = f?;
        if f.file_type()?.is_dir() {
            for obj in fs::read_dir(f.path())? {
                bytes += obj?.metadata()?.len();
            }
        } else {
            bytes += f.metadata()?.len();
        }
    }
    let entries = rounds + 1;
    let branches = entries - entries.count_ones() as usize;
    ensure!(bytes as usize == 2360 + boot_len + frames + certificates + 4 * rounds + 80 * branches);
    let t = Instant::now();
    let trusted = ArchiveHead::open(
        LAB,
        default_genesis_hash(LAB),
        entries as u64,
        pin,
        &fs::read(archive.join("head"))?,
    )?;
    let mut cold = BoundedReader::new(trusted, archive, 0)?;
    let (chain, genesis, activation, validators, notes): (
        u64,
        Hash,
        u64,
        Vec<Address>,
        Vec<(Hash, EncryptedNote)>,
    ) = serde_json::from_slice(&decompress(&cold.get(1)?, 32 << 20)?)?;
    ensure!(
        chain == LAB
            && genesis == default_genesis_hash(LAB)
            && activation == 1
            && validators == roster
    );
    let mut config = NodeConfig::shared_network_default()?;
    config.protocol_schedule = fort_node::ProtocolSchedule::v5_to_v6_at(activation, false);
    config.chain_id = chain;
    config.genesis_hash = genesis;
    config.trusted_validators = validators;
    let db = Arc::new(SqliteStateProvider::open(dir.join("fresh.db"))?);
    let restored = FortNode::new(config, db.clone(), FortVm::with_defaults()?);
    db.commit_batch(StateWriteBatch {
        new_notes: notes,
        ..Default::default()
    })?;
    for h in 1..=rounds as u64 {
        let entry = cold.get(h + 1)?;
        let mut part = entry.as_slice();
        let n = u32::from_le_bytes(take(&mut part)?) as usize;
        ensure!(n < part.len());
        let cert: FinalityCertificate =
            serde_json::from_slice(&decompress(&part[..n], 128 << 10)?)?;
        ensure!(cert.height == h && cert.verify(chain, genesis, Some(&roster), 3));
        let block = fort_node::packed::decode_archive(&part[n..])?;
        ensure!(block.header.height == h && block.header.block_hash() == cert.block_hash);
        restored.apply_verified_block(block).await?;
        let check = restored.signed_checkpoint()?;
        ensure!(
            check.roots == cert.roots
                && check.manifest_hash == cert.manifest_hash
                && check.block_hash == cert.block_hash
        );
        restored.record_finality_certificate(cert)?;
    }
    ensure!(restored.state_roots()? == last.roots && cold.cached_bytes() == 0);
    eprintln!("cold V6 replay passed payments={n} genesis={boot_len} branches={branches} total_logical={bytes} bytes_per_payment={:.3} replay_ms={} retained_payload=0",bytes as f64/n as f64,t.elapsed().as_millis());
    Ok(())
}
