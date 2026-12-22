//! Experimental de novo synthetic payments only. Nothing here accepts signed
//! chain 4080 blocks or authorizes a new format on the network.
use super::*;
use plonky2::{
    field::{
        goldilocks_field::GoldilocksField as F,
        types::{Field, PrimeField64},
    },
    hash::{keccak::KeccakHash, poseidon::PoseidonHash, poseidon2::Poseidon2Hash as H},
    iop::{
        target::{BoolTarget, Target as T},
        witness::{PartialWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData},
        config::{GenericConfig, Hasher, PoseidonGoldilocksConfig as C},
        proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget},
    },
};
use std::time::Instant;
type B = CircuitBuilder<F, 2>;
type Quad = [T; 4];
type Proof = ProofWithPublicInputs<F, C, 2>;
type Data = CircuitData<F, C, 2>;
fn field(v: u64) -> F {
    F::from_canonical_u64(v)
}
fn config(zk: bool) -> CircuitConfig {
    let mut c = CircuitConfig::standard_recursion_config();
    c.zero_knowledge = zk;
    c.security_bits = 120;
    c.fri_config.num_query_rounds = 36;
    if zk {
        // Let the library recompute every blinding row for this schedule.
        c.num_routed_wires = 48;
        c.fri_config.rate_bits = 4;
        c.fri_config.num_query_rounds = 27;
        c.fri_config.reduction_strategy =
            plonky2::fri::FriReductionStrategy::ConstantArityBits(2, 2);
    }
    c
}
const LEAF: u64 = 0x46544e01;
const NODE: u64 = 0x46544e02;
const OUTER: u64 = 0x46544e03;
mod round;
mod wallet;
// Full-width Keccak Merkle commitments at the last merge. The challenger
// and public-input hashing follow the pinned library implementation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct K;
impl GenericConfig<2> for K {
    type F = F;
    type FE = <C as GenericConfig<2>>::FE;
    type Hasher = KeccakHash<32>;
    type InnerHasher = PoseidonHash;
}
type Seal = ProofWithPublicInputs<F, K, 2>;
type Child = ProofWithPublicInputsTarget<2>;
type Key = plonky2::plonk::circuit_data::VerifierCircuitData<F, C, 2>;
type Check = plonky2::plonk::circuit_data::VerifierCircuitData<F, K, 2>;

fn parent(left: &[F], right: &[F]) -> Vec<F> {
    let mut pre = vec![field(NODE)];
    pre.extend_from_slice(left);
    pre.extend_from_slice(right);
    let mut out = H::hash_no_pad(&pre).elements.to_vec();
    out.push(left[4] + right[4]);
    out
}
fn statement(rows: &[Encoded], context: Hash) -> Vec<F> {
    let mut layer: Vec<_> = rows.iter().map(wallet::leaf).collect();
    while layer.len() > 1 {
        layer = layer
            .chunks_exact(2)
            .map(|x| parent(&x[0], &x[1]))
            .collect();
    }
    let mut pre = vec![field(OUTER), field(LAB)];
    pre.extend(&layer[0]);
    pre.extend(words(context));
    H::hash_no_pad(&pre).elements.to_vec()
}
fn words(h: Hash) -> [F; 8] {
    std::array::from_fn(|i| field(u32::from_le_bytes(h[i * 4..][..4].try_into().unwrap()) as u64))
}
struct Targets {
    kids: Vec<Child>,
    binding: Vec<T>,
}
impl Targets {
    fn assign(&self, kids: &[Proof], binding: Option<Hash>) -> Result<PartialWitness<F>> {
        ensure!(self.kids.len() == kids.len() && binding.is_some() == !self.binding.is_empty());
        let mut w = PartialWitness::new();
        for (t, k) in self.kids.iter().zip(kids) {
            w.set_proof_with_pis_target(t, k)?;
        }
        if let Some(h) = binding {
            for (&t, x) in self.binding.iter().zip(words(h)) {
                w.set_target(t, x)?;
            }
        }
        Ok(w)
    }
}
// No witness-supplied verifier data, fan-in, level, or padding. Every level
// has a fixed key for its child shape, shared by all pairs at that level.
fn layer(key: &Key, n: usize, outer: bool) -> (B, Targets) {
    let mut cfg = config(false);
    if outer {
        cfg.fri_config.rate_bits = 5;
        cfg.fri_config.num_query_rounds = 21;
    }
    let mut b = B::new(cfg);
    let vk = b.constant_verifier_data(&key.verifier_only);
    let kids: Vec<_> = (0..if n == 1 { 1 } else { 2 })
        .map(|_| {
            let proof = b.add_virtual_proof_with_pis(&key.common);
            b.verify_proof::<C>(&proof, &vk, &key.common);
            let size = b.constant(field(n.div_ceil(2) as u64));
            b.connect(proof.public_inputs[4], size);
            proof
        })
        .collect();
    let mut pi = kids[0].public_inputs.clone();
    if n > 1 {
        let other = &kids[1].public_inputs;
        let mut msg = vec![b.constant(field(NODE))];
        msg.extend(&pi);
        msg.extend(other);
        let digest = b.hash_n_to_hash_no_pad_p2::<H>(msg);
        let count = b.add(pi[4], other[4]);
        pi = digest.elements.to_vec();
        pi.push(count);
    }
    let binding = if outer {
        let ts = b.add_virtual_targets(8);
        let mut msg = vec![b.constant(field(OUTER)), b.constant(field(LAB))];
        msg.extend(pi);
        msg.extend(&ts);
        pi = b.hash_n_to_hash_no_pad_p2::<H>(msg).elements.to_vec();
        ts
    } else {
        vec![]
    };
    b.register_public_inputs(&pi);
    (b, Targets { kids, binding })
}
fn size(n: usize) -> Result<()> {
    ensure!(
        n.is_power_of_two() && n <= MAX_ROWS,
        "expected 1..1024 power of two"
    );
    Ok(())
}
fn verifier(n: usize) -> Result<Check> {
    size(n)?;
    let mut key = wallet::Wallet::build().data.verifier_data();
    let mut width = 2;
    while width < n {
        key = layer(&key, width, false).0.build_verifier::<C>();
        width *= 2;
    }
    Ok(layer(&key, n, true).0.build_verifier::<K>())
}
// The entire builder interface consists of already blinded proof bytes,
// canonical public rows, an archive commitment and the static leaf key.
fn aggregate(key: Key, items: Vec<Vec<u8>>, rows: &[Encoded], binding: Hash) -> Result<Vec<u8>> {
    let n = rows.len();
    size(n)?;
    ensure!(items.len() == n);
    let start = Instant::now();
    let mut proofs = Vec::new();
    for (item, row) in items.into_iter().zip(rows) {
        ensure!((1..=MAX_PROOF).contains(&item.len()));
        let proof = Proof::from_bytes(item.clone(), &key.common)?;
        ensure!(proof.public_inputs == wallet::leaf(row) && proof.to_bytes() == item);
        key.verify(proof.clone())?;
        proofs.push(proof);
    }
    eprintln!("ingress n={n} us={}", start.elapsed().as_micros());
    let mut key = key;
    let mut width = 2;
    while width < n {
        let t = Instant::now();
        let (b, targets) = layer(&key, width, false);
        let data = b.build::<C>();
        let setup = t.elapsed();
        let t = Instant::now();
        let mut next = Vec::new();
        for pair in proofs.chunks_exact(2) {
            let p = data.prove(targets.assign(pair, None)?)?;
            ensure!(p.public_inputs == parent(&pair[0].public_inputs, &pair[1].public_inputs));
            data.verify(p.clone())?;
            next.push(p);
        }
        eprintln!(
            "merge width={width} pairs={} degree={} setup_us={} prove_check_us={} bytes={}",
            next.len(),
            data.common.degree(),
            setup.as_micros(),
            t.elapsed().as_micros(),
            next[0].to_bytes().len()
        );
        proofs = next;
        key = data.verifier_data();
        width *= 2;
    }
    let t = Instant::now();
    let (b, targets) = layer(&key, n, true);
    let data = b.build::<K>();
    let setup = t.elapsed();
    let t = Instant::now();
    let p = data.prove(targets.assign(&proofs, Some(binding))?)?;
    let elapsed = t.elapsed();
    let raw = p.to_bytes();
    check(&data.verifier_data(), &raw, rows, binding)?;
    eprintln!(
        "outer n={n} degree={} setup_us={} prove_us={} bytes={} aggregate_us={}",
        data.common.degree(),
        setup.as_micros(),
        elapsed.as_micros(),
        raw.len(),
        start.elapsed().as_micros()
    );
    Ok(raw)
}
fn check(v: &Check, raw: &[u8], rows: &[Encoded], binding: Hash) -> Result<()> {
    ensure!((1..=MAX_PROOF).contains(&raw.len()));
    let p = Seal::from_bytes(raw.to_vec(), &v.common)?;
    ensure!(
        p.public_inputs == statement(rows, binding) && p.to_bytes() == raw,
        "wrong archive statement"
    );
    v.verify(p)
}
mod fixture;
pub use fixture::{issue, produce, Produced};
mod transport;
pub use transport::{assemble, INPUT_CAP};

const FRAME: &[u8; 8] = b"FTNAT001";
const BASE_CAP: usize = LIMIT + MAX_PROOF + 16;
const FAST: &[u8; 8] = b"FTNAT002";
const MAX_KEY: usize = 4096;
pub const CAP: usize = BASE_CAP + 12 + MAX_KEY;
fn tag(row: &Encoded) -> Hash {
    let mut bytes = b"fort:4099:native01:statement:".to_vec();
    bytes.extend(row);
    sha3_256(&bytes)
}
fn context(pin: Hash, height: u64, history: &[u8]) -> Hash {
    let mut b = b"fort:4099:native01:seal:".to_vec();
    b.extend(pin);
    b.extend(height.to_le_bytes());
    b.extend(sha3_256(history));
    sha3_256(&b)
}
fn rows(d: &Decoded<'_>) -> Result<Vec<Encoded>> {
    ensure!(d.seal.is_empty());
    let mut rows = vec![];
    for b in &d.history.blocks {
        ensure!(b.payments.len() == b.witness_hashes.len());
        for (tx, hash) in b.payments.iter().zip(&b.witness_hashes) {
            let row = inputs(tx)?;
            ensure!(tag(&row) == *hash, "wrong native statement tag");
            rows.push(row);
        }
    }
    size(rows.len())?;
    Ok(rows)
}
fn frame(history: &[u8], seal: &[u8]) -> Result<Vec<u8>> {
    let mut b = FRAME.to_vec();
    for part in [history, seal] {
        b.extend(u32::try_from(part.len())?.to_le_bytes());
        b.extend(part);
    }
    Ok(b)
}
fn unpack_frame(
    pin: Hash,
    height: u64,
    bytes: &[u8],
) -> Result<(Decoded<'_>, Vec<Encoded>, Hash, &[u8])> {
    ensure!(bytes.len() <= BASE_CAP);
    let mut rest = bytes.strip_prefix(FRAME).context("expected native frame")?;
    let history = field_part(&mut rest, LIMIT)?;
    let seal = field_part(&mut rest, MAX_PROOF)?;
    ensure!(rest.is_empty() && !seal.is_empty());
    let d = decode_bundle(pin, height, history)?;
    let rows = rows(&d)?;
    Ok((d, rows, context(pin, height, history), seal))
}
use super::field as field_part;
// Each hash is pinned by the reader, independent of the untrusted archive.
// Rebuild with descriptors() and check all sizes when the circuit changes.
const PINS: [&str; 11] = [
    "18691720bf9f76b3ca96d9bd75ead97c739d0d8372ec1fa308dab6f7795b2ce9", // 1
    "bc0c4877a74a8e007887ae5ca4a9432ddfc112139509b539890adbdb304df914", // 2
    "9c365e8fe79ad6302d5c0af4ec1e6f95cea66d7bd402c2f331f9e0ad7da3189c", // 4
    "188959994e03c9de34d8537067f633e8165a06ffd3aef34e6f8b51f77c4a40f2", // 8
    "482374933710e49843a38548f07ec5917e172dd28e31ab648499c705f9d9a6cc", // 16
    "963f9f32eb218aec32288b62cbbf424f39fba2f4fb62ce16f1fd8432a30fb714", // 32
    "8f148edb7ced2af722f2ff995727c38132b55ca17fda6b0e5450a748afaa6f72", // 64
    "1afac5939604d03b0d4b6455849dfeec1e05782ba576c7d9db9749d8f639ecd6", // 128
    "709a5efc386bae6077164e11f87d6dbdc670eef4f57494906e7da68d35dd7302", // 256
    "57de9bbadea3ed8f17b9a64e04dbddd0f66f3d47bfd595301d053cceeed369b5", // 512
    "e23a6e02bfa602a4dbdcddc808621d9a33a1a97c3b9e69054b019555b5a6e339", // 1024
];
use plonky2::util::serialization::DefaultGateSerializer;

fn checked_descriptor(n: usize, bytes: &[u8]) -> Result<Check> {
    size(n)?;
    ensure!(
        bytes.len() <= MAX_KEY && hex::encode(sha3_256(bytes)) == PINS[n.ilog2() as usize],
        "unexpected verifier descriptor"
    );
    Check::from_bytes(bytes.to_vec(), &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("verifier decoding"))
}
/// Generate the same verification data for every archive of this shape.
/// This includes the entire serialized key in the archive, no cache files.
pub fn pack_fast(pin: Hash, height: u64, base: &[u8]) -> Result<Vec<u8>> {
    let (_, rows, binding, raw) = unpack_frame(pin, height, base)?;
    let n = rows.len();
    let key = verifier(n)?;
    check(&key, raw, &rows, binding)?;
    let vk = key
        .to_bytes(&DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("verifier encoding"))?;
    checked_descriptor(n, &vk)?;
    let mut out = FAST.to_vec();
    out.extend(u32::try_from(vk.len())?.to_le_bytes());
    out.extend(vk);
    out.extend(base);
    Ok(out)
}
/// Offline measurement only, including oversize archives. No state import.
pub fn measure(pin: Hash, height: u64, bytes: &[u8]) -> Result<Hash> {
    let start = Instant::now();
    ensure!(bytes.len() <= CAP);
    let (key, base) = if let Some(mut rest) = bytes.strip_prefix(FAST) {
        let key = field_part(&mut rest, MAX_KEY)?;
        (Some(key), rest)
    } else {
        (None, bytes)
    };
    let (d, rows, binding, raw) = unpack_frame(pin, height, base)?;
    let n = rows.len();
    let t = Instant::now();
    let v = match key {
        Some(x) => checked_descriptor(n, x)?,
        None => verifier(n)?,
    };
    let setup = t.elapsed();
    let t = Instant::now();
    check(&v, raw, &rows, binding)?;
    let verify = t.elapsed();
    let t = Instant::now();
    let snap = transition(&d)?;
    let replay = t.elapsed();
    // Charge the compiled 32-byte shape pin again in the fast case.
    let charged = bytes.len() + if key.is_some() { 32 } else { 0 };
    let total = charged + EXTRA;
    eprintln!(
        "cold n={n} bytes={total} per_payment={:.3} fits={} setup_us={} check_us={} state_us={} total_us={}",
        total as f64 / n as f64,
        fits(charged, n),
        setup.as_micros(),
        verify.as_micros(),
        replay.as_micros(),
        start.elapsed().as_micros()
    );
    Ok(snap.meta.commitment())
}

/// Rebuild the small public verifier descriptors from source, without any
/// archive, keys, chain data, proofs or external setup.
pub fn descriptors() -> Result<String> {
    let mut out = String::new();
    let mut key = wallet::Wallet::build().data.verifier_data();
    for n in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024] {
        let data = layer(&key, n, true).0.build_verifier::<K>();
        let bytes = data
            .to_bytes(&DefaultGateSerializer)
            .map_err(|_| anyhow::anyhow!("serialize verifier"))?;
        eprintln!(
            "descriptor n={n} bytes={} sha3={}",
            bytes.len(),
            hex::encode(sha3_256(&bytes))
        );
        out.push_str(&format!("{n} {}\n", hex::encode(sha3_256(&bytes))));
        if n >= 2 && n < MAX_ROWS {
            key = layer(&key, n, false).0.build_verifier::<C>();
        }
    }
    Ok(out)
}

#[cfg(test)]
#[test]
fn rederive_all_native_pins() -> Result<()> {
    let actual = descriptors()?;
    let mut expected = String::new();
    for (i, pin) in PINS.iter().enumerate() {
        expected.push_str(&format!("{} {pin}\n", 1 << i));
    }
    ensure!(actual == expected, "static verifier drift");
    Ok(())
}

#[cfg(test)]
mod fanin;
