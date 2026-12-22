//! One source of proof bytes for all five multiproofs, OOD, remainder and
//! the original SHA3-256 TxWitness digest. No untrusted offsets or indices.
use super::*;
use binius_circuits::{blake3::blake3_fixed, sha3::fixed_length::sha3_256};
use std::collections::BTreeMap;
use winter_utils::ByteWriter;
pub type Hash = [u8; 32];
pub type D = [Wire; 4];
pub fn digest(b: &Builder, words: &[Wire]) -> D {
    let mask = b.add_constant_64(u32::MAX as u64);
    let msg: Vec<_> = words
        .iter()
        .flat_map(|&x| [b.band(x, mask), b.shr(x, 32)])
        .collect();
    let hash = blake3_fixed(b, &msg, words.len() * 8);
    std::array::from_fn(|i| b.bxor(hash[2 * i], b.shl(hash[2 * i + 1], 32)))
}
pub fn words(h: Hash) -> [u64; 4] {
    std::array::from_fn(|i| u64::from_le_bytes(h[8 * i..8 * i + 8].try_into().unwrap()))
}
pub struct Public<'a> {
    pub b: &'a Builder,
    pub values: Vec<Word>,
}
impl<'a> Public<'a> {
    pub fn input(&mut self, x: u64) -> Wire {
        self.values.push(Word(x));
        self.b.add_inout()
    }
    pub fn hash(&mut self, h: Hash) -> D {
        words(h).map(|x| self.input(x))
    }
}

// Witness words include the digest domain, type, version and length prefix.
// Each read reuses the SHA3 input wires, even at a byte-unaligned offset.
pub struct Tape<'a> {
    pub b: &'a Builder,
    pub words: Vec<Wire>,
    pub prefix: Vec<u8>,
    pub checks: Vec<usize>,
    pos: usize,
    end: usize,
}
impl<'a> Tape<'a> {
    pub fn new(b: &'a Builder, len: usize) -> Result<Self> {
        ensure!((1..=96 * 1024).contains(&len));
        let mut prefix = b"fort:tx:wit:v2:".to_vec();
        prefix.extend([1, 2]);
        prefix.extend((len as u32).to_le_bytes());
        let end = prefix.len() + len;
        let words = (0..end.div_ceil(8)).map(|_| b.add_witness()).collect();
        let mut tape = Self {
            b,
            words,
            prefix: prefix.clone(),
            pos: 0,
            end,
            checks: vec![],
        };
        tape.fixed(&prefix)?;
        Ok(tape)
    }
    fn read(&mut self, n: usize) -> Result<Wire> {
        ensure!(
            (1..=8).contains(&n) && self.pos + n <= self.end,
            "proof extent"
        );
        let b = self.b;
        let i = self.pos / 8;
        let byte = self.pos % 8;
        let mut w = self.words[i];
        if byte != 0 {
            w = b.shr(w, (8 * byte) as u32);
            if byte + n > 8 {
                w = b.bxor(w, b.shl(self.words[i + 1], (64 - 8 * byte) as u32));
            }
        }
        self.pos += n;
        if n < 8 {
            w = b.band(w, b.add_constant_64((1u64 << (8 * n)) - 1));
        }
        Ok(w)
    }
    pub fn fixed(&mut self, bytes: &[u8]) -> Result<()> {
        for part in bytes.chunks(8) {
            let mut buf = [0; 8];
            buf[..part.len()].copy_from_slice(part);
            self.b.assert_eq(
                "proof encoding",
                self.read(part.len())?,
                self.b.add_constant_64(u64::from_le_bytes(buf)),
            );
        }
        Ok(())
    }
    // Known locations for differential tests. Never used as proof inputs.
    pub fn mark(&mut self) {
        self.checks.push(self.pos - self.prefix.len());
    }
    pub fn take(&mut self, n: usize) -> Result<Vec<Wire>> {
        (0..n).map(|_| self.read(8)).collect()
    }
    pub fn finish(&self, expected: D) -> Result<()> {
        ensure!(self.pos == self.end, "trailing proof bytes");
        if self.end % 8 != 0 {
            self.b.assert_zero(
                "canonical final word",
                self.b
                    .shr(*self.words.last().unwrap(), (8 * (self.end % 8)) as u32),
            );
        }
        let actual = sha3_256(self.b, &self.words, self.end);
        self.b.assert_eq_v("V2 witness digest", actual, expected);
        Ok(())
    }
}

fn size(value: usize) -> Vec<u8> {
    let mut buf = vec![];
    buf.write_usize(value);
    buf
}

// Winterfell serializes the sibling vectors by the index in each frontier,
// reusing the vector at that index in the next frontier. Compute all sizes
// solely from the public transcript, before reading any witness.
pub fn open(
    t: &mut Tape<'_>,
    positions: &[usize],
    width: usize,
    depth: usize,
    root: D,
    fri: bool,
) -> Result<Vec<Vec<Wire>>> {
    let b = t.b;
    let mut keys = positions.to_vec();
    keys.sort_unstable();
    keys.dedup();
    ensure!(
        keys.len() == positions.len()
            && !keys.is_empty()
            && keys.iter().all(|&p| p < 1usize << depth)
    );
    let mut counts = vec![
        0;
        keys.iter()
            .map(|i| i / 2)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    ];
    for level in 0..depth {
        let mut parents = Vec::new();
        let mut i = 0;
        while i < keys.len() {
            parents.push(keys[i] / 2);
            if keys.get(i + 1) == Some(&(keys[i] ^ 1)) {
                i += 2;
            } else {
                let group = if level == 0 { parents.len() - 1 } else { i };
                counts[group] += 1;
                i += 1;
            }
        }
        keys = parents;
    }
    let path_len = 1
        + size(counts.len()).len()
        + counts
            .iter()
            .map(|&n| size(n).len() + n * 32)
            .sum::<usize>();
    let frame = |n: usize| {
        if fri {
            (n as u32).to_le_bytes().to_vec()
        } else {
            size(n)
        }
    };
    t.fixed(&frame(positions.len() * width * 8))?;
    let mut rows = Vec::new();
    let mut current = BTreeMap::new();
    t.mark();
    for &p in positions {
        let row = t.take(width)?;
        current.insert(p, digest(b, &row));
        rows.push(row);
    }
    t.fixed(&frame(path_len))?;
    t.fixed(&[depth as u8])?;
    t.fixed(&size(counts.len()))?;
    let mut siblings = Vec::new();
    for n in counts {
        t.fixed(&size(n))?;
        let mut group = std::collections::VecDeque::new();
        if n > 0
            && siblings
                .iter()
                .all(|g: &std::collections::VecDeque<D>| g.is_empty())
        {
            t.mark();
        }
        for _ in 0..n {
            group.push_back(D::try_from(t.take(4)?).unwrap());
        }
        siblings.push(group);
    }
    for level in 0..depth {
        let mut parents = BTreeMap::new();
        let mut i = 0;
        while let Some((k, value)) = current.pop_first() {
            let group = if level == 0 { parents.len() } else { i };
            let other = if let Some(w) = current.remove(&(k ^ 1)) {
                i += 1;
                w
            } else {
                siblings[group].pop_front().context("missing sibling")?
            };
            let ordered = if k % 2 == 0 {
                [value, other]
            } else {
                [other, value]
            };
            parents.insert(k / 2, digest(b, &ordered.concat()));
            i += 1;
        }
        current = parents;
    }
    ensure!(siblings.iter().all(|x| x.is_empty()) && current.len() == 1);
    b.assert_eq_v("Merkle root", current[&0], root);
    Ok(rows)
}
