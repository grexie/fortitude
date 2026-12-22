//! The reader specializes the same circuit from authenticated public inputs
//! and a fixed-size header. Private data is read only through the tape.
use super::*;
const DOMAIN: usize = 8192;
pub(super) fn constrain<'a>(
    io: &mut Public<'a>,
    public: &ShieldedStarkPublicInputs,
    signed: Hash,
    h: &Header,
    batched: bool,
    pool: &mut Option<Vec<forest::Path>>,
) -> Result<Tape<'a>> {
    let b = io.b;
    let opts = default_proof_options();
    // Fail closed on a changed proof profile until the wire relation is ported.
    use winterfell::{BatchingMethod::Linear, FieldExtension::Quadratic};
    ensure!(opts == ProofOptions::new(36, 8, 12, Quadratic, 4, 31, Linear, Linear));
    ensure!(binius_verifier::SECURITY_BITS >= fort_zk::MIN_CONJECTURED_SECURITY_BITS as usize);
    let shape = TraceInfo::new(TRACE_WIDTH, TRACE_LEN);
    let air = ShieldedTxAir::new(shape.clone(), public.clone(), opts.clone());
    let ctx = air.context();
    let cols = ctx.num_constraint_composition_columns();
    let context = winter_air::proof::Context::new::<F>(
        shape,
        opts.clone(),
        ctx.num_transition_constraints() + ctx.num_assertions(),
    );
    let fri = opts.to_fri_options();
    ensure!(
        TRACE_WIDTH == 71
            && TRACE_LEN == 1024
            && air.lde_domain_size() == DOMAIN
            && fri.folding_factor() == 4
            && fri.num_fri_layers(DOMAIN) == 3
            && opts.num_queries() == 36
            && opts.grinding_factor() == 12
    );
    let mut seed: Vec<F> = context.to_elements();
    seed.extend(public.to_elements());
    let expected = io.hash(signed);
    let roots = h.roots.map(|r| io.hash(r));
    let ood = io.hash(h.ood);
    let mut coin = transcript::Channel::new(io, &seed);
    coin.merge(h.roots[0], roots[0]);
    let cc = ConstraintCompositionCoefficients {
        transition: (0..ctx.num_transition_constraints())
            .map(|_| coin.draw())
            .collect::<Result<Vec<_>>>()?,
        boundary: (0..ctx.num_assertions())
            .map(|_| coin.draw())
            .collect::<Result<Vec<_>>>()?,
    };
    coin.merge(h.roots[1], roots[1]);
    let z = coin.draw()?;
    coin.merge(h.ood, ood);
    let deep = (0..TRACE_WIDTH + cols)
        .map(|_| coin.draw())
        .collect::<Result<Vec<_>>>()?;
    let mut alphas = vec![];
    for (&root, &input) in h.roots[2..].iter().zip(&roots[2..]) {
        coin.merge(root, input);
        alphas.push(coin.draw()?);
    }
    let positions = coin.positions(h.nonce, &opts)?;
    let mut t = Tape::new(b, h.len)?;
    t.mark();
    t.fixed(&context.to_bytes())?;
    t.fixed(&[positions.len() as u8])?;
    t.fixed(&192u16.to_le_bytes())?;
    for root in roots {
        t.mark();
        b.assert_eq_v("commitment", root, t.take(4)?.try_into().unwrap());
    }
    let trace = auth::open(&mut t, &positions, TRACE_WIDTH, 13, roots[0], false, pool)?;
    let quotient = auth::open(&mut t, &positions, cols * 2, 13, roots[1], false, pool)?;
    let mut frame = |width: usize| -> Result<Vec<Wire>> {
        t.fixed(&((1 + 32 * width) as u16).to_le_bytes())?;
        t.fixed(&[2])?;
        t.mark();
        t.take(4 * width)
    };
    let tr = frame(TRACE_WIDTH)?;
    let qr = frame(cols)?;
    let (tc, tn) = tr.split_at(TRACE_WIDTH * 2);
    let (qc, qn) = qr.split_at(cols * 2);
    b.assert_eq_v(
        "OOD digest",
        auth::digest(b, &[tc, qc, tn, qn].concat()),
        ood,
    );
    let decode = |w: &[Wire]| {
        w.chunks_exact(2)
            .map(|pair| Ext::read(b, pair))
            .collect::<Vec<_>>()
    };
    let (tc, tn, qc, qn) = (decode(tc), decode(tn), decode(qc), decode(qn));
    ood::verify(b, &air, public, z, cc, &tc, &tn, &qc)?;
    let c = |v: Q| Ext::constant(b, v);
    let zero = c(Q::ZERO);
    let project = |row: &[Ext<'a>], q: &[Ext<'a>]| {
        row.iter()
            .chain(q)
            .zip(&deep)
            .fold(zero, |s, (&v, &k)| s + v * c(k))
    };
    let a = project(&tc, &qc);
    let d = project(&tn, &qn);
    let mut gen = air.lde_domain_generator();
    let offset = air.domain_offset();
    let mut values = Vec::new();
    for (i, &p) in positions.iter().enumerate() {
        let x = Q::from(offset * gen.exp(p as u64));
        let d0 = x - z;
        let d1 = x - z * Q::from(air.trace_domain_generator());
        ensure!(d0 != Q::ZERO && d1 != Q::ZERO);
        let s = if batched {
            dot::project(b, &trace[i], &decode(&quotient[i]), &deep)
        } else {
            let mut s = zero;
            for (&w, &k) in trace[i].iter().zip(&deep) {
                s += c(k).scale(Scalar::checked(b, w));
            }
            for (&v, &k) in decode(&quotient[i]).iter().zip(&deep[TRACE_WIDTH..]) {
                s += v * c(k);
            }
            s
        };
        values.push((s - a) * c(d0.inv()) + (s - d) * c(d1.inv()));
    }
    let mut unique = positions;
    let mut size = DOMAIN;
    let quarter = Q::from(F::new(4).inv());
    let rotation = Q::from(F::get_root_of_unity(2).inv());
    t.fixed(&[3])?;
    for layer in 0..3 {
        size /= 4;
        let mut folded = Vec::new();
        for &p in &unique {
            if !folded.contains(&(p % size)) {
                folded.push(p % size);
            }
        }
        let words = auth::open(
            &mut t,
            &folded,
            8,
            size.ilog2() as usize,
            roots[2 + layer],
            true,
            pool,
        )?;
        let rows = words.iter().map(|r| decode(r)).collect::<Vec<_>>();
        for (&p, &y) in unique.iter().zip(&values) {
            let index = folded
                .iter()
                .position(|&k| k == p % size)
                .context("missing lane")?;
            y.equal(rows[index][p / size], "selected FRI lane");
        }
        values.clear();
        for (&p, row) in folded.iter().zip(&rows) {
            let x = offset * gen.exp(p as u64);
            let mut ratio = alphas[layer] * Q::from(x.inv());
            let mut sum = zero;
            for &v in row {
                let weight = (Q::ONE + ratio) * (Q::ONE + ratio.square()) * quarter;
                sum += v * c(weight);
                ratio *= rotation;
            }
            values.push(sum);
        }
        gen = gen.square().square();
        unique = folded;
    }
    t.fixed(&256u16.to_le_bytes())?;
    t.mark();
    let rem = t.take(32)?;
    b.assert_eq_v("FRI remainder", auth::digest(b, &rem), roots[5]);
    let coeff = decode(&rem);
    for (&p, &y) in unique.iter().zip(&values) {
        let x = field::constant(b, offset * gen.exp(p as u64));
        coeff
            .iter()
            .fold(zero, |v, &k| v.scale(x) + k)
            .equal(y, "remainder evaluation");
    }
    t.fixed(&[0])?;
    t.mark();
    t.fixed(&h.nonce.to_le_bytes())?;
    t.finish(expected)?;
    Ok(t)
}
