//! Pack two independent BLAKE3 parent compressions into the low and high
//! halves of the same wires. Paths and sibling consumption remain independent.
use super::{
    auth::{digest, D},
    Builder, Result,
};
use anyhow::{ensure, Context};
use binius_circuits::blake3::{blake3_compress_2x, CHUNK_END, CHUNK_START, IV, ROOT};
use std::collections::{BTreeMap, VecDeque};

type Pair = [D; 2];

fn parents(b: &Builder, a: Pair, z: Pair) -> [D; 2] {
    let mask = b.add_constant_64(u32::MAX as u64);
    let both = |v: u32| b.add_constant_64(u64::from(v) * 0x100000001);
    let block = std::array::from_fn(|i| {
        let half = |p: &Pair| {
            let w = p[i / 8][i / 2 % 4];
            if i % 2 == 0 {
                b.band(w, mask)
            } else {
                b.shr(w, 32)
            }
        };
        b.bxor(half(&a), b.shl(half(&z), 32))
    });
    // Each ordered pair is an ordinary, unkeyed 64-byte BLAKE3 message.
    let out = blake3_compress_2x(
        b,
        IV.map(both),
        block,
        both(0),
        both(0),
        both(64),
        both(CHUNK_START | CHUNK_END | ROOT),
    );
    std::array::from_fn(|lane| {
        std::array::from_fn(|i| {
            let half = |w| {
                if lane == 0 {
                    b.band(w, mask)
                } else {
                    b.shr(w, 32)
                }
            };
            b.bxor(half(out[2 * i]), b.shl(half(out[2 * i + 1]), 32))
        })
    })
}

pub(super) struct Path {
    pub current: BTreeMap<usize, D>,
    pub siblings: Vec<VecDeque<D>>,
    pub depth: usize,
    pub root: D,
}

impl Path {
    fn next(&mut self, level: usize) -> Result<Vec<(usize, Pair)>> {
        let mut jobs = Vec::new();
        let mut i = 0;
        while let Some((k, value)) = self.current.pop_first() {
            let group = if level == 0 { jobs.len() } else { i };
            let other = if let Some(w) = self.current.remove(&(k ^ 1)) {
                i += 1;
                w
            } else {
                self.siblings
                    .get_mut(group)
                    .and_then(|q| q.pop_front())
                    .context("missing sibling")?
            };
            let pair = if k % 2 == 0 {
                [value, other]
            } else {
                [other, value]
            };
            jobs.push((k / 2, pair));
            i += 1;
        }
        Ok(jobs)
    }
    fn finish(&self, b: &Builder) -> Result<()> {
        ensure!(self.siblings.iter().all(VecDeque::is_empty) && self.current.len() == 1);
        b.assert_eq_v(
            "Merkle root",
            *self.current.get(&0).context("root index")?,
            self.root,
        );
        Ok(())
    }
    pub fn single(mut self, b: &Builder) -> Result<()> {
        for level in 0..self.depth {
            for (key, pair) in self.next(level)? {
                self.current.insert(key, digest(b, &pair.concat()));
            }
        }
        self.finish(b)
    }
}

// Match only by tree type and depth. Each lane uses its own queried indices,
// left/right order and sibling queue. No path supplied by the other wallet
// can replace a missing node. A leftover parent uses the original gadget.
pub(super) fn bind(b: &Builder, mut paths: Vec<Path>) -> Result<()> {
    ensure!(matches!(paths.len(), 5 | 10));
    if paths.len() == 5 {
        for p in paths {
            p.single(b)?;
        }
        return Ok(());
    }
    let second = paths.split_off(5);
    for (mut a, mut z) in paths.into_iter().zip(second) {
        ensure!(a.depth == z.depth);
        for level in 0..a.depth {
            let x = a.next(level)?;
            let y = z.next(level)?;
            let count = x.len().min(y.len());
            for (&(i, x), &(j, y)) in x.iter().zip(&y) {
                let [l, r] = parents(b, x, y);
                a.current.insert(i, l);
                z.current.insert(j, r);
            }
            for (tree, tail) in [(&mut a, &x[count..]), (&mut z, &y[count..])] {
                for &(i, job) in tail {
                    tree.current.insert(i, digest(b, &job.concat()));
                }
            }
        }
        a.finish(b)?;
        z.finish(b)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use binius_core::word::Word;
    use binius_frontend::Wire;
    #[test]
    fn distinct_lanes_match_native_and_reject_changed_roots() -> Result<()> {
        let b = Builder::new();
        let inputs: [[Wire; 8]; 2] =
            std::array::from_fn(|_| std::array::from_fn(|_| b.add_witness()));
        let expected: [[Wire; 4]; 2] =
            std::array::from_fn(|_| std::array::from_fn(|_| b.add_inout()));
        let [a, z] = inputs.map(|v| [v[..4].try_into().unwrap(), v[4..].try_into().unwrap()]);
        let hashes = parents(&b, a, z);
        for i in 0..2 {
            b.assert_eq_v("paired parent", hashes[i], expected[i]);
        }
        let c = b.try_build()?;
        for seed in 0..8u64 {
            let check = |bad: Option<usize>| -> Result<()> {
                let mut f = c.new_witness_filler();
                for lane in 0..2 {
                    let mut data = Vec::new();
                    for (i, &wire) in inputs[lane].iter().enumerate() {
                        let v = match seed {
                            0 => 0u64.wrapping_sub(lane as u64),
                            1 => 0xffff_ffff << (32 * lane),
                            _ => {
                                (seed * 16 + (lane * 8 + i) as u64).wrapping_mul(0x9e3779b97f4a7c15)
                            }
                        };
                        f[wire] = Word(v);
                        data.extend(v.to_le_bytes());
                    }
                    let hash = super::super::auth::words(*blake3::hash(&data).as_bytes());
                    for (i, (&wire, x)) in expected[lane].iter().zip(hash).enumerate() {
                        f[wire] = Word(x ^ u64::from(bad == Some(lane) && i == seed as usize % 4));
                    }
                }
                c.populate_wire_witness(&mut f)?;
                c.constraint_system().verify(&f.into_value_vec())?;
                Ok(())
            };
            check(None)?;
            for i in 0..2 {
                assert!(check(Some(i)).is_err());
            }
        }
        Ok(())
    }
}
