//! Compare four binary inner levels with two four-way levels on the very
//! same sixteen wallet proofs. No different proof type can enter the reader.
use super::*;

fn fold(b: &mut B, a: &[T], c: &[T]) -> Vec<T> {
    let mut msg = vec![b.constant(field(NODE))];
    msg.extend(a);
    msg.extend(c);
    let mut out = b.hash_n_to_hash_no_pad_p2::<H>(msg).elements.to_vec();
    out.push(b.add(a[4], c[4]));
    out
}

fn four(key: &Key, width: usize) -> (B, Targets) {
    let mut b = B::new(config(false));
    let vk = b.constant_verifier_data(&key.verifier_only);
    let mut kids = vec![];
    for _ in 0..4 {
        let p = b.add_virtual_proof_with_pis(&key.common);
        b.verify_proof::<C>(&p, &vk, &key.common);
        let count = b.constant(field((width / 4) as u64));
        b.connect(p.public_inputs[4], count);
        kids.push(p);
    }
    let l = fold(&mut b, &kids[0].public_inputs, &kids[1].public_inputs);
    let r = fold(&mut b, &kids[2].public_inputs, &kids[3].public_inputs);
    let output = fold(&mut b, &l, &r);
    b.register_public_inputs(&output);
    (
        b,
        Targets {
            kids,
            binding: vec![],
        },
    )
}
fn compare(arity: usize, mut key: Key, mut ps: Vec<Proof>) -> Result<Vec<F>> {
    let mut width = 1;
    let mut total = 0;
    while ps.len() > 1 {
        width *= arity;
        let t = Instant::now();
        let (b, targets) = if arity == 2 {
            layer(&key, width, false)
        } else {
            four(&key, width)
        };
        let d = b.build::<C>();
        let setup = t.elapsed().as_micros();
        let t = Instant::now();
        let mut next = vec![];
        for group in ps.chunks_exact(arity) {
            let proof = d.prove(targets.assign(group, None)?)?;
            d.verify(proof.clone())?;
            next.push(proof);
        }
        let us = t.elapsed().as_micros();
        total += us;
        eprintln!("inner arity={arity} width={width} groups={} degree={} setup_us={setup} prove_check_us={us}",next.len(),d.common.degree());
        key = d.verifier_data();
        ps = next;
    }
    eprintln!("inner arity={arity} total_us={total}");
    Ok(ps.pop().unwrap().public_inputs)
}
#[test]
#[ignore = "explicit offline prover benchmark"]
fn fan_in() -> Result<()> {
    use fort_crypto::ShieldedWallet;
    let db = MemoryStateProvider::new();
    let mut seed = vec![];
    let mut senders = vec![];
    for _ in 0..16 {
        let sender = ShieldedWallet::generate()?;
        let (note, c) = EncryptedNote::seal(
            &sender.payment_address(),
            fixture::FUNDS,
            [0; 32],
            b"sender",
        )?;
        seed.push((note.commitment(), c));
        senders.push(sender);
    }
    db.commit_batch(StateWriteBatch {
        new_notes: seed.clone(),
        ..Default::default()
    })?;
    let wallet = wallet::Wallet::build();
    let mut leaves = vec![];
    for (i, sender) in senders.iter().enumerate() {
        let (tx, x) = fixture::payment(&db, &seed, sender, i)?;
        let p = wallet.prove(&inputs(&tx)?, &x)?;
        wallet.data.verify(p.clone())?;
        leaves.push(p);
    }
    let key = wallet.data.verifier_data();
    drop(wallet);
    drop(senders);
    let a = compare(2, key.clone(), leaves.clone())?;
    let b = compare(4, key, leaves)?;
    ensure!(a == b && a[4] == field(16));
    Ok(())
}
