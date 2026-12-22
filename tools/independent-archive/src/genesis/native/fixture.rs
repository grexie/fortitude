//! Synthetic, in-memory chain only. Build a signed history from funded
//! genesis using V6 transfer economics, with a new statement-root rule.
//! Only this fixture knows the synthetic test wallets and signing keys.
use super::*;
use fort_crypto::{
    compute_value_commitment, random_bytes, PqKeypair, ShieldedNote, ShieldedWallet, SpendWitness,
};
use fort_node::{types::ProposerTipNote, StateCheckpoint};
use fort_zk::{hash::*, OutputNoteWitness, ShieldedStarkWitness, SpendInputWitness};
const FEE: u128 = 3_000_000;
pub(super) const FUNDS: u128 = 1_000_000_000;

pub(super) fn payment(
    db: &MemoryStateProvider,
    seed: &Seed,
    from: &ShieldedWallet,
    i: usize,
) -> Result<(TxBody, ShieldedStarkWitness)> {
    let to = ShieldedWallet::generate()?;
    let (cm, enc) = &seed[i];
    let note = from.try_open_note(cm, enc).context("open funded note")?;
    let spent = SpendWitness::real(note, db.note_merkle_path(i as u64)?.context("path")?);
    let (dummy, nf) = from.dummy_spend()?;
    let send = 1000 + i as u128;
    let (a, x) = EncryptedNote::seal(&to.payment_address(), send, [0; 32], b"recv")?;
    let (b, y) = EncryptedNote::seal(
        &from.payment_address(),
        FUNDS - send - FEE,
        [0; 32],
        b"change",
    )?;
    ensure!(
        to.try_open_note(&a.commitment(), &x)
            .context("recipient")?
            .value
            == send
    );
    ensure!(
        from.try_open_note(&b.commitment(), &y)
            .context("change")?
            .value
            == FUNDS - send - FEE
    );
    let blind = random_bytes::<32>()?;
    let salt = random_bytes::<32>()?;
    let tx = TxBody {
        chain_id: LAB,
        gas_limit: 300_000,
        gas_price: 10,
        read_set: vec![],
        write_set: vec![],
        kind: TxKind::Shielded(ShieldedTxBody {
            anchor_root: db.state_roots()?.note_root,
            nullifiers: vec![from.nullifier_for(&spent.note), nf],
            output_commitments: vec![a.commitment(), b.commitment()],
            encrypted_notes: vec![x, y],
            attached_value_commitment: compute_value_commitment(0, &blind),
            disclosed_value: None,
            fee: FEE,
            caller_tag: from.derive_caller_tag(&Address::ZERO, Some(salt)),
            target_contract: None,
            deploy_salt: None,
            payload: vec![],
            fee_sponsor: None,
        }),
    };
    let spend = |s: &SpendWitness| -> Result<SpendInputWitness> {
        let mut path = [(false, [Default::default(); 4]); SHIELDED_TREE_DEPTH];
        ensure!(s.merkle_path.siblings.len() == path.len());
        for (dest, (right, h)) in path.iter_mut().zip(&s.merkle_path.siblings) {
            *dest = (
                *right,
                bytes32_to_felts_strict(h).map_err(anyhow::Error::msg)?,
            );
        }
        Ok(SpendInputWitness {
            active: s.active,
            spend_key: bytes32_to_felts_hashed(&from.spend_key),
            stealth_tweak: derive_stealth_tweak_felts(&s.note.shared_secret, &s.note.blinding),
            value: if s.active { s.note.value } else { 0 },
            blinding: bytes32_to_felts_hashed(&s.note.blinding),
            merkle_siblings: path,
        })
    };
    let output = |o: &ShieldedNote| -> Result<OutputNoteWitness> {
        Ok(OutputNoteWitness {
            value: o.value,
            stealth_pk_hash: bytes32_to_felts_strict(&o.stealth_pk_hash)
                .map_err(anyhow::Error::msg)?,
            blinding: bytes32_to_felts_hashed(&o.blinding),
        })
    };
    Ok((
        tx,
        ShieldedStarkWitness {
            inputs: [spend(&spent)?, spend(&dummy)?],
            outputs: [output(&a)?, output(&b)?],
            attached_value: 0,
            attached_value_blinding: bytes32_to_felts_hashed(&blind),
            tag_salt: tag_salt_to_felts(Some(&salt)),
            zk_blinding_seed: random_bytes::<32>()?,
        },
    ))
}

pub struct Produced {
    pub bytes: Vec<u8>,
    pub pin: Hash,
    pub height: u64,
    pub state: Hash,
}
pub fn produce(n: usize) -> Result<Produced> {
    generate(n, false)
}

/// Emit public inputs for an independent builder process. This never returns
/// wallet openings, spend keys, blinding seeds, or witness traces.
pub fn issue(n: usize) -> Result<Produced> {
    generate(n, true)
}
fn generate(n: usize, public_job: bool) -> Result<Produced> {
    size(n)?;
    let start = Instant::now();
    let wallet = wallet::Wallet::build();
    eprintln!(
        "static_wallet degree={} setup_us={}",
        wallet.data.common.degree(),
        start.elapsed().as_micros()
    );
    let keys = [
        PqKeypair::generate(SigAlg::MlDsa65)?,
        PqKeypair::generate(SigAlg::MlDsa65)?,
        PqKeypair::generate(SigAlg::MlDsa65)?,
    ];
    let roster = keys.each_ref().map(|k| k.address());
    let operator = ShieldedWallet::generate()?;
    let (mut seed, mut senders) = (vec![], vec![]);
    for _ in 0..n {
        let from = ShieldedWallet::generate()?;
        let (note, enc) = EncryptedNote::seal(&from.payment_address(), FUNDS, [0; 32], b"sender")?;
        seed.push((note.commitment(), enc));
        senders.push(from);
    }
    let db = MemoryStateProvider::new();
    db.commit_batch(StateWriteBatch {
        new_notes: seed.clone(),
        ..Default::default()
    })?;
    let schedule = ProtocolSchedule::v5_to_v6_at(1, false);
    let fuel = SHIELDED_TRANSFER_FLAT_GAS
        + FortVm::with_defaults()?
            .for_protocol(6)
            .pq_fuel()
            .shielded_proof_verify;
    let mut market = LocalFeeMarket::default();
    let mut parent = [0; 32];
    let mut meta = vec![];
    let mut certs = vec![];
    let mut data = vec![];
    let mut proofs = vec![];
    let mut times = vec![];
    let mut width = None;
    let active = Instant::now();
    for group in senders.chunks(128) {
        let height = meta.len() as u64 + 1;
        let timestamp_ms = height * 1000;
        market.set_min_base_fee(schedule.params_for_height(height).min_base_fee);
        let burn = market.base_fee_for(None) * fuel as u128;
        let mut batch = StateWriteBatch::default();
        let mut receipts = vec![];
        let mut ids = vec![];
        let mut tags = vec![];
        for (j, sender) in group.iter().enumerate() {
            let (body, x) = payment(&db, &seed, sender, proofs.len())?;
            let row = inputs(&body)?;
            let t = Instant::now();
            let proof = wallet.prove(&row, &x)?.to_bytes();
            times.push(t.elapsed().as_micros());
            ensure!(*width.get_or_insert(proof.len()) == proof.len() && proof.len() <= MAX_PROOF);
            proofs.push(proof);
            let s = validate_record(&body)?;
            batch.nullifiers.extend(&s.nullifiers);
            batch.new_notes.extend(
                s.output_commitments
                    .iter()
                    .copied()
                    .zip(s.encrypted_notes.iter().cloned()),
            );
            ids.push(body.tx_hash());
            tags.push(tag(&row));
            pack(&mut data, &body)?;
            data.extend(tag(&row));
            receipts.push(TxReceipt {
                tx_hash: body.tx_hash(),
                block_height: height,
                tx_index: j as u32,
                success: true,
                status: "Success".into(),
                fuel_consumed: fuel,
                gas_paid: FEE,
                base_fee_burned: burn,
                priority_tip: FEE - burn,
                deployed_contract: None,
                events: vec![],
                output: vec![],
            });
        }
        let tips = (FEE - burn) * group.len() as u128;
        let tip = ProposerTipNote::seal(&operator.payment_address(), tips)?;
        batch
            .new_notes
            .push((tip.commitment, tip.encrypted_note.clone()));
        let roots = db.commit_batch(batch)?;
        let mut h = BlockHeader {
            chain_id: LAB,
            protocol_version: 6,
            upgrade_signal: None,
            height,
            timestamp_ms,
            parent_hash: parent,
            state_root: roots.state_root,
            accounts_root: roots.accounts_root,
            note_root: roots.note_root,
            nullifier_root: roots.nullifier_root,
            txs_root: compute_list_root(&ids),
            witness_root: compute_list_root(&tags),
            receipts_root: compute_list_root(
                &receipts.iter().map(TxReceipt::digest).collect::<Vec<_>>(),
            ),
            base_fee_burned: burn * group.len() as u128,
            priority_tips: tips,
            proposer: roster[0],
            proposer_sig_alg: keys[0].alg,
            proposer_pubkey: keys[0].pubkey.clone(),
            proposer_sig: vec![],
        };
        h.proposer_sig = keys[0].sign(&h.signing_digest())?;
        parent = h.block_hash();
        market.update_after_block(&Default::default());
        let final_roots = db.commit_batch(StateWriteBatch {
            meta: Some(ChainMeta {
                height,
                last_block_hash: parent,
                last_timestamp_ms: Some(timestamp_ms),
                active_protocol_version: 6,
                min_base_fee: market.min_base_fee,
                hotspot_base_fees: market.hotspot_base_fees(),
                ..Default::default()
            }),
            ..Default::default()
        })?;
        ensure!(roots == final_roots);
        let manifest_hash = db.export_snapshot()?.compute_manifest_hash(&roots);
        let cp = StateCheckpoint {
            chain_id: LAB,
            genesis_hash: default_genesis_hash(LAB),
            protocol_version: 6,
            height,
            timestamp_ms,
            block_hash: parent,
            roots,
            manifest_hash,
            validator: Address::ZERO,
            sig_alg: SigAlg::MlDsa65,
            pubkey: vec![],
            signature: vec![],
        };
        certs.push(FinalityCertificate {
            chain_id: LAB,
            genesis_hash: default_genesis_hash(LAB),
            height,
            block_hash: parent,
            roots,
            manifest_hash,
            attestations: keys
                .iter()
                .map(|k| cp.clone().sign(k))
                .collect::<Result<_>>()?,
        });
        meta.push(Block {
            header: h,
            txs: vec![],
            witnesses: vec![],
            receipts,
            proposer_tip_note: Some(tip),
        });
    }
    times.sort_unstable();
    eprintln!(
        "wallet n={n} bytes={} p50_us={} max_us={} total_us={}",
        width.unwrap(),
        times[(n - 1) / 2],
        times[n - 1],
        times.iter().sum::<u128>()
    );
    let cert = certs.pop().context("terminal")?;
    let height = cert.height;
    let trust = Trust {
        prior_height: 0,
        prior_block: [0; 32],
        prior_timestamp_ms: 0,
        end_height: height,
        end_block: parent,
        end_manifest: cert.manifest_hash,
        roster,
        tip_pin: pin_tips(&meta)?,
    };
    let z = compress(&serde_json::to_vec(&(&meta, &cert))?)?;
    let mut history = MAGIC.to_vec();
    history.extend((n as u32).to_le_bytes());
    history.extend((z.len() as u32).to_le_bytes());
    history.extend(z);
    history.extend(data);
    let (_, journal, rest) = inspect(&trust, &history)?;
    ensure!(rest.is_empty());
    let p = Prepared {
        history,
        statements: vec![],
        journal,
        count: n,
    };
    let plan = candidate(&p, &trust, &seed, &certs)?;
    let pin = plan.pin;
    let history = plan.bytes;
    let state = db.export_snapshot()?.meta.commitment();
    drop(senders);
    if public_job {
        return Ok(Produced {
            bytes: transport::encode_job(&history, proofs)?,
            pin,
            height,
            state,
        });
    }
    let key = wallet.data.verifier_data();
    drop(wallet);
    let d = decode_bundle(pin, height, &history)?;
    let rows = rows(&d)?;
    let seal = aggregate(key, proofs, &rows, context(pin, height, &history))?;
    let bytes = frame(&history, &seal)?;
    eprintln!(
        "produced n={n} history_pins={} seal_frame={} bytes={} active_us={} total_us={}",
        history.len() + EXTRA,
        seal.len() + 16,
        bytes.len() + EXTRA,
        active.elapsed().as_micros(),
        start.elapsed().as_micros()
    );
    Ok(Produced {
        bytes,
        pin,
        height,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_zk::derive_expected_public_outputs;

    fn replace_claim(row: &Encoded, x: &ShieldedStarkWitness) -> Result<Encoded> {
        let mut p = decode(row).map_err(anyhow::Error::msg)?;
        (
            p.nullifiers,
            p.output_commitments,
            p.attached_value_commitment,
            p.caller_tag,
        ) = derive_expected_public_outputs(x, &p.asset_id, &p.target_contract);
        Ok(encode(&p))
    }

    #[test]
    fn independent_leaf_privacy_shape_and_spend_constraints() -> Result<()> {
        let sender = ShieldedWallet::generate()?;
        let mut seed = vec![];
        for amount in [FUNDS, 37] {
            let (n, c) = EncryptedNote::seal(&sender.payment_address(), amount, [0; 32], b"test")?;
            seed.push((n.commitment(), c));
        }
        let db = MemoryStateProvider::new();
        db.commit_batch(StateWriteBatch {
            new_notes: seed.clone(),
            ..Default::default()
        })?;
        let (body, x) = payment(&db, &seed, &sender, 0)?;
        let row = inputs(&body)?;
        ensure!(row == replace_claim(&row, &x)?);
        let wallet = wallet::Wallet::build();
        let prove = |row: &Encoded, x: &ShieldedStarkWitness| -> Result<Vec<u8>> {
            let p = wallet.prove(row, x)?;
            let bytes = p.to_bytes();
            wallet.data.verify(p)?;
            Ok(bytes)
        };
        let a = prove(&row, &x)?;
        let b = prove(&row, &x)?;
        ensure!(a != b && a.len() == b.len());
        // Use the other funded note as a second active input. The two paths
        // take opposite directions at the bottom of the tree.
        let mut both = x.clone();
        let second = sender
            .try_open_note(&seed[1].0, &seed[1].1)
            .context("second")?;
        let s = &mut both.inputs[1];
        s.active = true;
        s.value = second.value;
        s.stealth_tweak = derive_stealth_tweak_felts(&second.shared_secret, &second.blinding);
        s.blinding = bytes32_to_felts_hashed(&second.blinding);
        for (out, (dir, h)) in s
            .merkle_siblings
            .iter_mut()
            .zip(db.note_merkle_path(1)?.context("path")?.siblings)
        {
            *out = (
                dir,
                bytes32_to_felts_strict(&h).map_err(anyhow::Error::msg)?,
            );
        }
        both.outputs[1].value += second.value;
        let other = replace_claim(&row, &both)?;
        let c = prove(&other, &both)?;
        ensure!(a.len() == c.len());
        let reject = |bad: &ShieldedStarkWitness| -> Result<()> {
            let claim = replace_claim(&row, bad)?;
            ensure!(prove(&claim, bad).is_err(), "accepted inconsistent witness");
            Ok(())
        };
        let mut bad = both.clone();
        bad.inputs[1].merkle_siblings[0].0 ^= true;
        reject(&bad)?;
        let mut bad = x.clone();
        bad.outputs[1].value += 1;
        reject(&bad)?;
        let mut bad = x.clone();
        bad.outputs[1].value = u128::MAX;
        reject(&bad)?;
        let mut bad = x.clone();
        bad.inputs[0].active = false;
        reject(&bad)?;
        let mut bad = x.clone();
        bad.inputs[1].value = 1;
        bad.outputs[0].value += 1;
        reject(&bad)?;
        let mut bad = x.clone();
        bad.inputs[0].spend_key = [Default::default(); 4];
        bad.inputs[1].spend_key = bad.inputs[0].spend_key;
        reject(&bad)?;
        for i in [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 384] {
            let mut changed = row;
            changed[i] ^= 1;
            ensure!(prove(&changed, &x).is_err(), "field {i}");
        }
        let mut changed = row;
        changed[352] ^= 1;
        ensure!(wallet::leaf(&changed) != wallet::leaf(&row));
        let rows = [row, other];
        let key = wallet.data.verifier_data();
        let ctx = [31; 32];
        ensure!(aggregate(key.clone(), vec![c.clone(), a.clone()], &rows, ctx).is_err());
        ensure!(aggregate(key.clone(), vec![a.clone()], &rows, ctx).is_err());
        let mut broken = a.clone();
        broken[200] ^= 1;
        ensure!(aggregate(key.clone(), vec![broken, c.clone()], &rows, ctx).is_err());
        let raw = aggregate(key, vec![a, c], &rows, ctx)?;
        let v = verifier(2)?;
        check(&v, &raw, &rows, ctx)?;
        ensure!(check(&v, &raw, &[other, row], ctx).is_err());
        ensure!(check(&v, &raw, &[row, row], ctx).is_err());
        ensure!(check(&v, &raw, &[changed, other], ctx).is_err());
        ensure!(check(&v, &raw, &rows, [30; 32]).is_err());
        Ok(())
    }

    #[test]
    fn native_shapes_and_envelopes() {
        for n in [0, 3, 17, 2048, usize::MAX] {
            assert!(size(n).is_err());
        }
        for n in [1, 2, 16, 256, 1024] {
            assert!(size(n).is_ok());
        }
        for b in [b"FTAUTH03", b"FORTIG01", b"FTNAT001"] {
            assert!(measure([0; 32], 1, b).is_err());
        }
    }
}
