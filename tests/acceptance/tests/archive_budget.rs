//! Opt-in offline measurement only. Never imported by a validator.
#![cfg(feature = "archive-lab")]
use fort_crypto::privacy::LocalPayments;
use fort_crypto::{
    compute_value_commitment, random_bytes, sha3_256, Address, EncryptedNote, PqKeypair,
    ShieldedWallet, SigAlg, SpendWitness, StarkShieldedEngine, NATIVE_FORT_ASSET_ID,
};
use fort_node::{
    compress_fip108_deterministic_v1, decompress_fip108_deterministic_v1, FinalityCertificate,
    FortNode, NodeConfig, ShieldedTxBody, StateKey, TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_state::{MemoryStateProvider, StateWriteBatch};
use fort_vm::FortVm;
use std::{sync::Arc, time::Instant};
fn make_payment(
    group: &mut LocalPayments,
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
    group
        .add(wallet, &spends, &outputs, &val_blinding, salt, &pub_inputs)
        .unwrap();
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
    TxEnvelope {
        body,
        witness: TxWitness::Shielded(proof),
    }
}
#[tokio::test]
async fn archive_budget() {
    let width = LocalPayments::COUNT;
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

    let mut group = LocalPayments::empty();
    let mut pubins = Vec::new();
    let mut recipients = vec![];
    for leaf in 0..width {
        let payee = ShieldedWallet::generate().unwrap();
        let tx = make_payment(
            &mut group,
            &leader,
            &alice,
            &payee,
            leaf as u64,
            1000 + leaf as u128,
            3_000_000,
            None,
            None,
            vec![],
            vec![],
            vec![],
            300_000,
        );
        pubins.push(
            tx.body
                .shielded_public_inputs(leader.genesis_hash())
                .unwrap(),
        );
        recipients.push(payee);
        leader.submit_tx(tx).unwrap();
    }
    let mut block = leader.produce_block_now().await.unwrap();
    assert_eq!(block.receipts.len(), width);
    assert!(block.receipts.iter().all(|r| r.success));
    // The scheduler can reorder independent transactions. Preserve a permutation
    // into the ordered public inputs against which the wallet built the proof.
    let mut permutation = vec![];
    for (i, tx) in block.txs.iter().enumerate() {
        let x = tx.shielded_public_inputs(leader.genesis_hash()).unwrap();
        let pos = pubins
            .iter()
            .position(|p| p.digest() == x.digest())
            .unwrap();
        permutation.push(pos as u8);
        let TxKind::Shielded(t) = &tx.kind else {
            panic!()
        };
        assert_eq!(
            recipients[pos]
                .try_open_note(&t.output_commitments[0], &t.encrypted_notes[0])
                .unwrap()
                .value,
            1000 + pos as u128
        );
        assert!(alice
            .try_open_note(&t.output_commitments[1], &t.encrypted_notes[1])
            .is_some());
        assert_eq!(block.receipts[i].tx_hash, tx.tx_hash());
    }
    let mut sorted = permutation.clone();
    sorted.sort();
    assert_eq!(sorted, (0..width as u8).collect::<Vec<_>>());
    let old = fort_node::packed::encode_archive(block.clone()).unwrap();
    let replica = make();
    replica.apply_verified_block(block.clone()).await.unwrap();
    assert_eq!(
        replica.state_roots().unwrap(),
        leader.state_roots().unwrap()
    );
    let start = Instant::now();
    let proof = group.finish().unwrap();
    let prove = start.elapsed();
    let start = Instant::now();
    LocalPayments::verify(&proof, &pubins).unwrap();
    let verify = start.elapsed();
    for i in [0, 1, 31, 63, 64, 127] {
        let mut changed = pubins.clone();
        changed[i].encrypted_notes_hash[1] ^= 1;
        assert!(LocalPayments::verify(&proof, &changed).is_err());
    }
    let mut dup = pubins.clone();
    dup[1] = dup[0].clone();
    assert!(LocalPayments::verify(&proof, &dup).is_err());
    let mut swapped = pubins.clone();
    swapped.swap(0, 1);
    assert!(LocalPayments::verify(&proof, &swapped).is_err());
    assert!(LocalPayments::verify(&proof, &pubins[..127]).is_err());
    let mut bad = proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(LocalPayments::verify(&bad, &pubins).is_err());
    // Distinct synthetic candidate header and finality. No V6 proof is removed from an actual chain.
    let mut commitment = b"fort:archive-lab:4099:v1".to_vec();
    commitment.extend(&permutation);
    commitment.extend(&proof);
    block.header.witness_root = sha3_256(&commitment);
    block.header.protocol_version = 4099;
    let keys: Vec<_> = (0..3)
        .map(|_| PqKeypair::generate(SigAlg::MlDsa65).unwrap())
        .collect();
    block.header.proposer = keys[0].address();
    block.header.proposer_pubkey = keys[0].pubkey.clone();
    block.header.proposer_sig = keys[0].sign(&block.header.signing_digest()).unwrap();
    assert!(block.header.verify_proposer_sig());
    let mut cp = leader.signed_checkpoint().unwrap();
    cp.protocol_version = 4099;
    cp.block_hash = block.header.block_hash();
    let cert = FinalityCertificate {
        chain_id: 4099,
        genesis_hash: leader.genesis_hash(),
        height: cp.height,
        block_hash: cp.block_hash,
        roots: cp.roots.clone(),
        manifest_hash: cp.manifest_hash,
        attestations: keys.iter().map(|k| cp.clone().sign(k).unwrap()).collect(),
    };
    let roster: Vec<_> = keys.iter().map(|k| k.address()).collect();
    assert!(cert.verify(4099, leader.genesis_hash(), Some(&roster), 3));
    block.witnesses.clear();
    let mut compact = vec![];
    for tx in &block.txs {
        let TxKind::Shielded(t) = &tx.kind else {
            panic!()
        };
        assert!(
            t.target_contract.is_none()
                && t.deploy_salt.is_none()
                && t.payload.is_empty()
                && t.fee_sponsor.is_none()
                && t.disclosed_value.is_none()
                && tx.read_set.is_empty()
                && tx.write_set.is_empty()
        );
        compact.extend(tx.chain_id.to_le_bytes());
        compact.extend(tx.gas_limit.to_le_bytes());
        compact.extend(tx.gas_price.to_le_bytes());
        compact.extend(t.anchor_root);
        compact.extend(t.fee.to_le_bytes());
        for b in t.nullifiers.iter().chain(&t.output_commitments) {
            compact.extend(b);
        }
        compact.extend(t.attached_value_commitment);
        compact.extend(t.caller_tag);
        for n in &t.encrypted_notes {
            assert_eq!((n.kem_ciphertext.len(), n.ciphertext.len()), (1088, 144));
            compact.extend(&n.kem_ciphertext);
            compact.extend(n.ephemeral_tag);
            compact.extend(&n.ciphertext);
            compact.extend(n.mac);
        }
    }
    let txs = std::mem::take(&mut block.txs);
    let meta =
        compress_fip108_deterministic_v1(&serde_json::to_vec(&(&block, &cert)).unwrap()).unwrap();
    let mut bytes = b"FORTBG01".to_vec();
    for part in [&meta, &permutation, &compact, &proof] {
        bytes.extend((part.len() as u32).to_le_bytes());
        bytes.extend(part);
    }
    println!("lab payments={width} legacy={} signed_metadata={} bodies={} proof={} complete={} bytes_per_payment={:.2} prove_ms={} verify_us={}",old.len(),meta.len(),compact.len(),proof.len(),bytes.len(),bytes.len() as f64/width as f64,prove.as_millis(),verify.as_micros());
    assert_eq!(txs.len(), width);
    let _: (fort_node::Block, FinalityCertificate) =
        serde_json::from_slice(&decompress_fip108_deterministic_v1(&meta, 1024 * 1024).unwrap())
            .unwrap();
    assert!(bytes.len() < 5_000 * width);
    let decoded = read_archive(&bytes, leader.genesis_hash(), &roster).unwrap();
    // Charge the actual frame, a complete head and a conservative 80 bytes per block
    // for the shared binary index (fewer than one branch per leaf over its lifetime).
    use fort_node::archive_reader::{ArchiveHead, BoundedReader};
    let dir = std::env::temp_dir().join(hex::encode(random_bytes::<16>().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let mut head = ArchiveHead::new(4099, leader.genesis_hash());
    head.append_verified(&dir, 1, &bytes).unwrap();
    let pin = head.digest();
    let encoded = head.encode();
    let stored = std::fs::read_dir(&dir)
        .unwrap()
        .flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
        .map(|e| e.unwrap().metadata().unwrap().len() as usize)
        .sum::<usize>();
    assert_eq!(stored, bytes.len());
    let charged = stored + encoded.len() + 80;
    assert!(charged < 5000 * width);
    for _ in 0..3 {
        let pinned = ArchiveHead::open(4099, leader.genesis_hash(), 1, pin, &encoded).unwrap();
        let mut client = BoundedReader::new(pinned, dir.clone(), 256 * 1024).unwrap();
        let fetched = client.get(1).unwrap();
        assert_eq!(fetched, bytes);
        assert_eq!(client.cached_bytes(), 0);
        assert_eq!(
            read_archive(&fetched, leader.genesis_hash(), &roster).unwrap(),
            decoded
        );
    }
    println!("one indexed batch logical_bytes={charged} ceiling_per_payment={:.3} readers=3 retained_each=0 cap=262144",charged as f64/width as f64);
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(decoded.txs, txs);
    assert_eq!(decoded.receipts, block.receipts);
    assert_eq!(decoded.header, block.header);
    for (i, tx) in decoded.txs.iter().enumerate() {
        let TxKind::Shielded(t) = &tx.kind else {
            panic!()
        };
        let pos = permutation[i] as usize;
        assert_eq!(
            recipients[pos]
                .try_open_note(&t.output_commitments[0], &t.encrypted_notes[0])
                .unwrap()
                .value,
            1000 + pos as u128
        );
        assert!(alice
            .try_open_note(&t.output_commitments[1], &t.encrypted_notes[1])
            .is_some());
    }
    for offset in [
        0,
        8,
        13,
        12 + meta.len() + 5,
        20 + meta.len() + width + 1100,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert!(read_archive(&changed, leader.genesis_hash(), &roster).is_err());
    }
    assert!(read_archive(&bytes[..bytes.len() - 1], leader.genesis_hash(), &roster).is_err());
    assert!(read_archive(&bytes, [8; 32], &roster).is_err());
    let mut longer = bytes.clone();
    longer.push(1);
    assert!(read_archive(&longer, leader.genesis_hash(), &roster).is_err());
    println!("readback: all bodies, receipt and transaction roots, proof, signatures, recipient notes and change checked");
}
/// Decode just the archive bytes with the expected network and independent roster.
/// The external chain context and the synthetic roster come from the test, never from the archive.
fn read_archive(
    bytes: &[u8],
    genesis: [u8; 32],
    roster: &[Address],
) -> anyhow::Result<fort_node::Block> {
    use anyhow::{ensure, Context};
    use fort_node::types::compute_list_root;
    use std::io::Read;
    const N: usize = LocalPayments::COUNT;
    fn take<const LEN: usize>(cursor: &mut &[u8]) -> anyhow::Result<[u8; LEN]> {
        let mut b = [0u8; LEN];
        cursor.read_exact(&mut b)?;
        Ok(b)
    }
    fn part<'a>(c: &mut &'a [u8]) -> anyhow::Result<&'a [u8]> {
        let n = u32::from_le_bytes(take(c)?) as usize;
        ensure!((1..=c.len()).contains(&n), "bad part length");
        let (bytes, rest) = c.split_at(n);
        *c = rest;
        Ok(bytes)
    }
    let mut frame = bytes
        .strip_prefix(b"FORTBG01")
        .context("unknown archive profile")?;
    ensure!(bytes.len() < N * 5000 && roster.len() == 3);
    let meta = part(&mut frame)?;
    let perm = part(&mut frame)?;
    let mut data = part(&mut frame)?;
    let proof = part(&mut frame)?;
    ensure!(frame.is_empty() && perm.len() == N && data.len() == N * 2808);
    let raw = decompress_fip108_deterministic_v1(meta, 1024 * 1024)?;
    let (mut b, cert): (fort_node::Block, FinalityCertificate) = serde_json::from_slice(&raw)?;
    ensure!(
        raw == serde_json::to_vec(&(&b, &cert))? && meta == compress_fip108_deterministic_v1(&raw)?
    );
    let header = &b.header;
    ensure!(
        header.chain_id == 4099
            && header.protocol_version == 4099
            && header.height == 1
            && header.parent_hash == [0; 32]
    );
    ensure!(header.verify_proposer_sig() && roster.contains(&header.proposer));
    ensure!(
        cert.verify(4099, genesis, Some(roster), 3)
            && cert.height == header.height
            && cert.block_hash == header.block_hash()
    );
    ensure!(
        cert.roots.state_root == header.state_root
            && cert.roots.accounts_root == header.accounts_root
            && cert.roots.note_root == header.note_root
            && cert.roots.nullifier_root == header.nullifier_root
    );
    ensure!(b.txs.is_empty() && b.witnesses.is_empty() && b.receipts.len() == N);
    if let Some(tip) = &b.proposer_tip_note {
        ensure!(tip.verify_value(header.priority_tips))
    } else {
        ensure!(header.priority_tips == 0)
    }
    let mut commitment = b"fort:archive-lab:4099:v1".to_vec();
    commitment.extend(perm);
    commitment.extend(proof);
    ensure!(header.witness_root == sha3_256(&commitment));
    let mut wallet_order = vec![None; N];
    for (i, &at) in perm.iter().enumerate() {
        let chain_id = u64::from_le_bytes(take(&mut data)?);
        let gas_limit = u64::from_le_bytes(take(&mut data)?);
        let gas_price = u128::from_le_bytes(take(&mut data)?);
        ensure!(chain_id == 4099 && gas_limit == 300_000 && gas_price == 10);
        let anchor_root = take(&mut data)?;
        let fee = u128::from_le_bytes(take(&mut data)?);
        ensure!(fee == 3_000_000);
        let nullifiers = vec![take(&mut data)?, take(&mut data)?];
        let output_commitments = vec![take(&mut data)?, take(&mut data)?];
        let attached_value_commitment = take(&mut data)?;
        let caller_tag = take(&mut data)?;
        let mut encrypted_notes = Vec::new();
        for _ in 0..2 {
            encrypted_notes.push(EncryptedNote {
                kem_ciphertext: take::<1088>(&mut data)?.to_vec(),
                ephemeral_tag: take(&mut data)?,
                ciphertext: take::<144>(&mut data)?.to_vec(),
                mac: take(&mut data)?,
            });
        }
        let body = TxBody {
            chain_id,
            gas_limit,
            gas_price,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers,
                output_commitments,
                encrypted_notes,
                attached_value_commitment,
                caller_tag,
                fee,
                disclosed_value: None,
                deploy_salt: None,
                target_contract: None,
                payload: vec![],
                fee_sponsor: None,
            }),
        };
        let receipt = &b.receipts[i];
        ensure!(
            receipt.tx_hash == body.tx_hash()
                && receipt.tx_index == i as u32
                && receipt.block_height == header.height
                && receipt.success
        );
        let entry = wallet_order.get_mut(at as usize).context("bad index")?;
        ensure!(entry.is_none());
        *entry = body.shielded_public_inputs(genesis);
        b.txs.push(body);
    }
    ensure!(data.is_empty());
    ensure!(
        compute_list_root(&b.txs.iter().map(|x| x.tx_hash()).collect::<Vec<_>>())
            == header.txs_root
    );
    ensure!(
        compute_list_root(&b.receipts.iter().map(|x| x.digest()).collect::<Vec<_>>())
            == header.receipts_root
    );
    let ordered = wallet_order
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .context("missing position")?;
    LocalPayments::verify(proof, &ordered)?;
    Ok(b)
}
