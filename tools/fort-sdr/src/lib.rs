//! Offline FIP-106 conformance. No registration, voting or pruning API.
//! Inputs are the verifier's independently authenticated registration and round.
//! The native graph, labels and paths are checked directly. The Winterfell
//! subproof checks encoding carries. This is not a succinct seal proof.
mod encoding;
pub mod koala_sdr;
use anyhow::{ensure, Result};
use blstrs::Scalar;
use filecoin_hashers::poseidon::{PoseidonDomain as D, PoseidonFunction, PoseidonHasher as H};
use merkletree::hash::Algorithm;
use sha2::{Digest, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Sha3_256, Shake256,
};
use storage_proofs_core::{api_version::ApiVersion, drgraph::Graph};
use storage_proofs_porep::stacked::{
    generate_replica_id, Column, LabelingProof, StackedBucketGraph, TOTAL_PARENTS,
};

pub type Node = [u8; 32];
type Graph32 = StackedBucketGraph<H>;
pub const COUNT: usize = 4;
const DEPTH: usize = 30;
const LAYERS: usize = 11;
const SEED: Node = {
    let mut s = [0; 32];
    s[0] = 8;
    s
};

pub fn profile() -> Node {
    Sha3_256::digest(include_bytes!("../observation.json")).into()
}

#[derive(Clone)]
pub enum Stage {
    Screen,
    Commit {
        height: u64,
        delay: u64,
        window: u64,
        inclusion: u64,
        beacon: Node,
    },
}
#[derive(Clone)]
pub struct Statement {
    pub context: [u8; 281],
    pub comm_c: Node,
    pub comm_r: Node,
    pub stage: Stage,
}
#[derive(Clone)]
pub struct ColumnOpening {
    pub index: u32,
    pub labels: [Node; LAYERS],
    pub path: Vec<[Node; 7]>,
}
#[derive(Clone)]
pub struct Opening {
    pub column: ColumnOpening,
    pub parents: [ColumnOpening; 14],
    pub data: Node,
    pub source_path: Vec<Node>,
    pub encoded: Node,
    pub replica_path: Vec<[Node; 7]>,
}

fn hash(tag: &[u8], fields: &[&[u8]]) -> Node {
    let mut h = Sha3_256::new()
        .chain_update(b"fort:porep:")
        .chain_update(tag)
        .chain_update(b":v2:");
    for f in fields {
        Digest::update(&mut h, f);
    }
    h.finalize().into()
}
fn graph(depth: usize) -> Result<Graph32> {
    Graph32::new_stacked(1usize << depth, 6, 8, SEED, ApiVersion::V1_1_0)
}
fn scalar(n: &Node) -> Result<Scalar> {
    Option::<Scalar>::from(Scalar::from_bytes_le(n))
        .ok_or_else(|| anyhow::anyhow!("non-canonical scalar"))
}
fn parent_d(a: Node, b: Node) -> Node {
    let mut v: Node = Sha256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into();
    v[31] &= 63;
    v
}

/// Canonical `FIP-106` zero-data `comm_d` commitment at Merkle `depth` (`STORAGE-007`).
/// At `depth == 30`, matches `fort_crypto::fip106_reserved_comm_d()` byte-for-byte.
pub fn reserved_comm_d(depth: usize) -> Node {
    let mut node = [0u8; 32];
    for _ in 0..depth {
        node = parent_d(node, node);
    }
    node
}
/// **LEGACY RESEARCH / OFFLINE CONFORMANCE HELPER (`STORAGE-007`):**
/// Computes a BLS12-381 Poseidon-8 octary parent node for the offline Filecoin-style
/// reference fixture in `tools/fort-sdr`.
///
/// **Distinct from production `fort-node` (`v0.8.7`):** Production PoSt verification in
/// `crates/fort-node/src/post_pipeline.rs` uses SHA3-256 domain-separated octary Merkle hashing
/// (`fort:oct:leaf:v2:` / `fort:oct:node:v2:`), and production `FIP-106` PoRep sealing uses
/// 11-layer KoalaBear `FTSEAL03` (`tools/fort-sdr/src/koala_sdr.rs`). Do NOT cross-verify
/// proofs between this legacy BLS12-381 Poseidon-8 helper and `fort-node` production PoSt.
#[deprecated(
    note = "Legacy BLS12-381 Poseidon-8 octary helper for offline fort-sdr fixtures only; production fort-node PoSt uses SHA3-256 fort:oct:leaf:v2: / fort:oct:node:v2: (post_pipeline.rs)"
)]
fn octary(group: &[Node; 8]) -> Result<Node> {
    let mut elems = [D::from([0u8; 32]); 8];
    for (dst, n) in elems.iter_mut().zip(group) {
        *dst = scalar(n)?.into()
    }
    Ok(PoseidonFunction::default().multi_node(&elems, 0).into())
}
/// Legacy BLS12-381 Poseidon-8 octary Merkle path verifier (distinct from production `fort-node`
/// SHA3-256 `fort:oct:leaf:v2:` / `fort:oct:node:v2:` in `post_pipeline.rs`, `STORAGE-007`).
#[allow(deprecated)]
fn authenticate(mut current: Node, mut index: u32, path: &[[Node; 7]], root: Node) -> Result<()> {
    for siblings in path {
        let pos = (index & 7) as usize;
        let mut group = [[0; 32]; 8];
        group[..pos].copy_from_slice(&siblings[..pos]);
        group[pos] = current;
        group[pos + 1..].copy_from_slice(&siblings[pos..]);
        current = octary(&group)?;
        index >>= 3;
    }
    ensure!(index == 0 && current == root, "wrong octary path");
    Ok(())
}
/// Legacy BLS12-381 Poseidon-11 column hash helper for offline `fort-sdr` fixtures (`STORAGE-007`).
fn column_hash(i: u32, labels: &[Node; LAYERS]) -> Result<Node> {
    ensure!(labels.iter().all(|l| l[31] < 64), "non-canonical label");
    Ok(
        Column::<H>::new(i, labels.iter().copied().map(D::from).collect())?
            .hash()
            .to_bytes_le(),
    )
}
fn check_column(c: &ColumnOpening, index: u32, depth: usize, root: Node) -> Result<()> {
    ensure!(
        c.index == index && c.path.len() == depth / 3,
        "column position or depth"
    );
    authenticate(column_hash(index, &c.labels)?, index, &c.path, root)
}

impl Statement {
    fn replica(&self) -> Node {
        let ctx = &self.context;
        generate_replica_id::<H, _>(
            ctx[72..104].try_into().unwrap(),
            u64::from_le_bytes(ctx[104..112].try_into().unwrap()),
            &hash(b"ticket", &[ctx]),
            &ctx[217..249],
            &SEED,
        )
        .into()
    }
    fn draw(&self, depth: usize) -> Result<([u32; COUNT], Node)> {
        let ctx = &self.context;
        ensure!(
            ctx[40..72] == profile()
                && ctx[184] <= 1
                && ((ctx[184] == 0) == (ctx[185..217] == [0; 32])),
            "wrong experiment profile or assignment kind"
        );
        ensure!(ctx[248] < 64, "non-canonical data root");
        // STORAGE-007 / ZK-004: Enforce canonical reserved_comm_d(depth) for RC vs AC sectors.
        let reserved = reserved_comm_d(depth);
        let comm_d: Node = ctx[217..249].try_into().unwrap();
        if ctx[184] == 0 {
            ensure!(
                comm_d == reserved,
                "RC sector (kind=0) comm_d must equal reserved_comm_d(depth)"
            );
        } else {
            ensure!(
                comm_d != reserved,
                "AC sector (kind=1) comm_d must not equal reserved_comm_d(depth)"
            );
        }
        let ticket = hash(b"ticket", &[ctx]);
        let pc = hash(b"precommit", &[&ticket, &self.comm_c, &self.comm_r]);
        let (stage, seed) = match self.stage {
            Stage::Screen => (0, hash(b"screen", &[&pc, &ctx[152..184]])),
            Stage::Commit {
                height,
                delay,
                window,
                inclusion,
                beacon,
            } => {
                ensure!(delay > 0 && window > 0, "zero delay or window");
                let j = height
                    .checked_add(delay)
                    .ok_or_else(|| anyhow::anyhow!("challenge overflow"))?;
                ensure!(
                    inclusion > j
                        && inclusion
                            <= j.checked_add(window)
                                .ok_or_else(|| anyhow::anyhow!("expiry overflow"))?,
                    "inclusion outside window"
                );
                (
                    1,
                    hash(
                        b"challenge",
                        &[&pc, &height.to_le_bytes(), &j.to_le_bytes(), &beacon],
                    ),
                )
            }
        };
        let mut x = Shake256::default();
        Update::update(&mut x, b"fort:porep:indices:v2:");
        Update::update(&mut x, &seed);
        let mut stream = x.finalize_xof();
        let mut indices = [0; COUNT];
        let mut count = 0;
        for _ in 0..256 {
            let mut word = [0; 4];
            stream.read(&mut word);
            let i = u32::from_le_bytes(word) & ((1 << depth) - 1);
            if i == 0 || indices.contains(&i) {
                continue;
            }
            indices[count] = i;
            count += 1;
            if count == COUNT {
                break;
            }
        }
        ensure!(count == COUNT, "draw exhausted");
        let ordered: Vec<u8> = indices.iter().flat_map(|v| v.to_le_bytes()).collect();
        Ok((
            indices,
            hash(
                b"direct-opening",
                &[
                    &[stage, depth as u8, COUNT as u8],
                    &pc,
                    &seed,
                    &ordered,
                    &self.replica(),
                ],
            ),
        ))
    }
    pub fn indices(&self) -> Result<[u32; COUNT]> {
        Ok(self.draw(DEPTH)?.0)
    }

    fn authenticate(&self, depth: usize, openings: &[Opening]) -> Result<encoding::Inputs> {
        ensure!(openings.len() == COUNT, "wrong opening count");
        let (indices, transcript) = self.draw(depth)?;
        let g = graph(depth)?;
        let id = D::from(self.replica());
        let mut triples = [[[0; 32]; 3]; COUNT];
        for (slot, (index, o)) in indices.into_iter().zip(openings).enumerate() {
            ensure!(
                o.data[31] < 64
                    && (self.context[184] != 0 || o.data == [0; 32])
                    && o.source_path.len() == depth
                    && o.replica_path.len() == depth / 3,
                "wrong path depth or data node"
            );
            let mut node = o.data;
            for (level, &sibling) in o.source_path.iter().enumerate() {
                ensure!(sibling[31] < 64, "non-canonical source sibling");
                node = if index >> level & 1 == 0 {
                    parent_d(node, sibling)
                } else {
                    parent_d(sibling, node)
                };
            }
            ensure!(node == self.context[217..249], "wrong source path");
            check_column(&o.column, index, depth, self.comm_c)?;
            let mut parents = [0; 14];
            g.parents(index as usize, &mut parents)?;
            for (column, i) in o.parents.iter().zip(parents) {
                check_column(column, i, depth, self.comm_c)?;
            }
            for layer in 0..LAYERS {
                let n = if layer == 0 { 6 } else { 14 };
                let ordered = (0..TOTAL_PARENTS)
                    .map(|p| {
                        let i = p % n;
                        D::from(o.parents[i].labels[if i < 6 { layer } else { layer - 1 }])
                    })
                    .collect();
                ensure!(
                    LabelingProof::<H>::new(layer as u32 + 1, index as u64, ordered)
                        .verify(&id, &D::from(o.column.labels[layer])),
                    "wrong SDR label"
                );
            }
            let key = o.column.labels[LAYERS - 1];
            ensure!(
                scalar(&o.data)? + scalar(&key)? == scalar(&o.encoded)?,
                "wrong replica encoding"
            );
            authenticate(o.encoded, index, &o.replica_path, self.comm_r)?;
            triples[slot] = [o.data, key, o.encoded];
        }
        Ok(encoding::Inputs {
            transcript,
            triples,
        })
    }

    /// Authenticate the supplied 32 GiB reference openings before producing the subproof.
    pub fn prove(&self, openings: &[Opening]) -> Result<Vec<u8>> {
        encoding::prove(self.authenticate(DEPTH, openings)?)
    }
    /// Call only with locally authenticated state. Success carries no capacity credit.
    pub fn verify(&self, openings: &[Opening], proof: &[u8]) -> Result<()> {
        ensure!(!proof.is_empty() && proof.len() <= 256 * 1024, "proof size");
        encoding::verify(proof, self.authenticate(DEPTH, openings)?)
    }
}

#[cfg(unix)]
mod disk;
#[cfg(unix)]
pub use disk::{full_trial, repair_fixture, repair_padded, Assignment, Replica, Retention, Window};
