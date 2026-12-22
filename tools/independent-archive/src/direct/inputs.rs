//! Derive every public coefficient from the same bytes as Winterfell 0.13.1.
//! This code runs on BOTH sides of the proof. No prover-supplied tape is trusted.
use super::*;
use circuit::Row;
use fort_zk::{ShieldedStarkPublicInputs, ShieldedTxAir, TRACE_LEN, TRACE_WIDTH};
use winter_air::proof::{merge_ood_evaluations, Queries, Table};
use winterfell::{
    crypto::{ElementHasher, Hasher, RandomCoin, VectorCommitment},
    math::{polynom, StarkField},
    ConstraintCompositionCoefficients, EvaluationFrame,
};

const DOMAIN: usize = 8192;
const LAYERS: usize = 3;
type Root = <H as Hasher>::Digest;
fn parse<T, E: std::fmt::Debug>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|e| anyhow::anyhow!("Winterfell input: {e:?}"))
}

fn authenticate<E: FieldElement<BaseField = F>>(
    query: Queries,
    cols: usize,
    positions: &[usize],
    root: Root,
) -> Result<Table<E>> {
    let (path, values) = parse(query.parse::<E, H, Tree>(DOMAIN, positions.len(), cols))?;
    let leaves: Vec<_> = values.rows().map(H::hash_elements).collect();
    parse(<Tree as VectorCommitment<H>>::verify_many(
        root, positions, &leaves, &path,
    ))?;
    Ok(values)
}

fn check_ood(
    air: &ShieldedTxAir,
    cc: ConstraintCompositionCoefficients<Q>,
    z: Q,
    frame: &EvaluationFrame<Q>,
    quotient: &[Q],
) -> Result<()> {
    let transition = air.get_transition_constraints(&cc.transition);
    let boundary = air.get_boundary_constraints(None, &cc.boundary);
    let mut values = vec![Q::ZERO; transition.num_main_constraints()];
    type Columns = Vec<Vec<F>>;
    static PERIODIC: OnceLock<(Columns, Columns)> = OnceLock::new();
    let values_now = air.get_periodic_column_values();
    let (original, polys) =
        PERIODIC.get_or_init(|| (values_now.clone(), air.get_periodic_column_polys()));
    ensure!(original == &values_now, "unexpected periodic columns");
    let periodic: Vec<Q> = polys
        .iter()
        .map(|poly| polynom::eval(poly, z.exp((TRACE_LEN / poly.len()) as u64)))
        .collect();
    air.evaluate_transition(frame, &periodic, &mut values);
    ensure!(transition.divisor().evaluate_at(z) != Q::ZERO);
    let mut expected = transition.combine_evaluations(&values, &[], z);
    for group in boundary.main_constraints() {
        expected += group.evaluate_at(frame.current(), z);
    }
    let power = z.exp(TRACE_LEN as u64);
    let actual = quotient.iter().rev().fold(Q::ZERO, |a, &b| a * power + b);
    ensure!(actual == expected, "inconsistent shielded AIR evaluation");
    Ok(())
}

// Four-point Lagrange interpolation on a multiplicative coset. For point x_i
// the weight is (1 + t + t^2 + t^3)/4, t = alpha / x_i. The selected lane
// rotates to column zero so no untrusted index appears in a constraint.
fn add_fold(row: &mut Vec<F>, values: &[Q], alpha: Q, point: F, selected: usize) {
    let inv_root = F::get_root_of_unity(2).inv();
    let inv4 = Q::from(F::new(4).inv());
    let mut t = alpha * Q::from(point.inv() * inv_root.exp(selected as u64));
    for i in 0..4 {
        let weight = (Q::ONE + t) * (Q::ONE + t.square()) * inv4;
        row.extend(values[(selected + i) % 4].to_base_elements());
        row.extend(weight.to_base_elements());
        t *= Q::from(inv_root);
    }
}

pub(super) fn derive(data: &[u8], public: ShieldedStarkPublicInputs) -> Result<Vec<Row>> {
    let proof = parse(Proof::from_bytes(data))?;
    let options = default_proof_options();
    let shape = TraceInfo::new(TRACE_WIDTH, TRACE_LEN);
    ensure!(
        proof.to_bytes() == data && proof.trace_info() == &shape && proof.options() == &options,
        "noncanonical or unsupported profile"
    );
    let policy = AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS);
    parse(policy.validate::<H>(&proof))?;
    let mut seed = proof.context.to_elements();
    seed.extend(public.to_elements());
    let air = ShieldedTxAir::new(shape.clone(), public, options.clone());
    let ctx = air.context();
    ensure!(
        proof.context
            == winter_air::proof::Context::new::<F>(
                shape,
                options.clone(),
                ctx.num_transition_constraints() + ctx.num_assertions()
            )
    );
    let columns = ctx.num_constraint_composition_columns();
    let part = options.partition_options();
    ensure!(
        part.partition_size::<F>(TRACE_WIDTH) == TRACE_WIDTH
            && part.partition_size::<Q>(columns) == columns
    );
    let fri = options.to_fri_options();
    ensure!(
        air.lde_domain_size() == DOMAIN
            && fri.folding_factor() == 4
            && fri.num_fri_layers(DOMAIN) == LAYERS
    );
    ensure!(proof.fri_proof.num_partitions() == 1 && proof.fri_proof.num_layers() == LAYERS);
    let (roots, qroot, fri_roots) = parse(proof.commitments.parse::<H>(1, LAYERS))?;
    ensure!(roots.len() == 1 && fri_roots.len() == LAYERS + 1 && proof.trace_queries.len() == 1);
    let mut coin = Coin::new(&seed);
    coin.reseed(roots[0]);
    let cc = parse(air.get_constraint_composition_coefficients(&mut coin))?;
    coin.reseed(qroot);
    let z: Q = parse(coin.draw())?;
    let (trace, quotient) = parse(proof.ood_frame.parse::<Q>(TRACE_WIDTH, 0, columns))?;
    check_ood(&air, cc, z, &trace.main_frame(), quotient.current_row())?;
    coin.reseed(H::hash_elements(&merge_ood_evaluations(&trace, &quotient)));
    let deep = parse(air.get_deep_composition_coefficients::<Q, _>(&mut coin))?;
    let mut alphas = Vec::new();
    for &root in &fri_roots {
        coin.reseed(root);
        alphas.push(parse(coin.draw::<Q>())?);
    }
    ensure!(
        coin.check_leading_zeros(proof.pow_nonce) >= options.grinding_factor(),
        "invalid query nonce"
    );
    let mut positions = parse(coin.draw_integers(options.num_queries(), DOMAIN, proof.pow_nonce))?;
    positions.sort_unstable();
    positions.dedup();
    ensure!(positions.len() == proof.num_unique_queries as usize);
    let states = authenticate::<F>(
        proof.trace_queries.into_iter().next().unwrap(),
        TRACE_WIDTH,
        &positions,
        roots[0],
    )?;
    let evaluations = authenticate::<Q>(proof.constraint_queries, columns, &positions, qroot)?;
    let remainder = parse(proof.fri_proof.parse_remainder::<Q>())?;
    ensure!(
        remainder.len() == 16 && H::hash_elements(&remainder) == fri_roots[LAYERS],
        "invalid FRI remainder commitment"
    );
    let (layers, paths) = parse(proof.fri_proof.parse_layers::<Q, H, Tree>(DOMAIN, 4))?;
    ensure!(layers.len() == LAYERS && paths.len() == LAYERS);

    let project = |a: &[Q], b: &[Q]| {
        a.iter()
            .chain(b)
            .zip(deep.trace.iter().chain(&deep.constraints))
            .fold(Q::ZERO, |s, (&v, &c)| s + v * c)
    };
    ensure!(deep.trace.len() == TRACE_WIDTH && deep.constraints.len() == columns);
    let a = project(trace.current_row(), quotient.current_row());
    let b = project(trace.next_row(), quotient.next_row());
    let mut gen = air.lde_domain_generator();
    let offset = air.domain_offset();
    let mut rows = Vec::with_capacity(positions.len());
    for &p in &positions {
        let x = Q::from(offset * gen.exp(p as u64));
        let d0 = x - z;
        let d1 = x - z * Q::from(air.trace_domain_generator());
        ensure!(d0 != Q::ZERO && d1 != Q::ZERO);
        let mut row = Vec::with_capacity(106 + 3 * TRACE_WIDTH + 4 * columns);
        for v in [a, b, d0, d1, d0 * d1] {
            row.extend(v.to_base_elements());
        }
        rows.push(Row(row));
    }
    // Multiproofs use first occurrence order from the previous layer.
    // Keep all original queries in the circuit, including paths which meet.
    let mut unique = positions.clone();
    let mut size = DOMAIN;
    for layer in 0..LAYERS {
        size /= 4;
        let mut folded = Vec::new();
        for &p in &unique {
            if !folded.contains(&(p % size)) {
                folded.push(p % size);
            }
        }
        let values = &layers[layer];
        ensure!(values.len() == 4 * folded.len());
        let leaves: Vec<_> = values.chunks_exact(4).map(H::hash_elements).collect();
        parse(<Tree as VectorCommitment<H>>::verify_many(
            fri_roots[layer],
            &folded,
            &leaves,
            &paths[layer],
        ))?;
        for (row, &p) in rows.iter_mut().zip(&positions) {
            let index = folded
                .iter()
                .position(|&i| i == p % size)
                .context("missing FRI row")?;
            let x = offset * gen.exp((p % size) as u64);
            add_fold(
                &mut row.0,
                &values[4 * index..4 * index + 4],
                alphas[layer],
                x,
                (p / size) % 4,
            );
        }
        gen = gen.square().square();
        unique = folded;
    }
    for (i, (row, &p)) in rows.iter_mut().zip(&positions).enumerate() {
        let x = offset * gen.exp((p % size) as u64);
        let mut power = F::ONE;
        for &coeff in remainder.iter().rev() {
            row.0.extend(coeff.to_base_elements());
            row.0.push(power);
            power *= x;
        }
        for (&v, &c) in states.get_row(i).iter().zip(&deep.trace) {
            row.0.push(v);
            row.0.extend(c.to_base_elements());
        }
        for (&v, &c) in evaluations.get_row(i).iter().zip(&deep.constraints) {
            row.0.extend(v.to_base_elements());
            row.0.extend(c.to_base_elements());
        }
        ensure!(row.0.len() == 106 + 3 * TRACE_WIDTH + 4 * columns);
    }
    Ok(rows)
}
