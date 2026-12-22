//! Recompute public challenges on both sides. Constrain the same transcript
//! inside the circuit, including rejected field draws and repeated positions.
use super::*;
use auth::{digest, Hash, Public, D};
use winter_utils::Randomizable;

pub struct Channel<'a> {
    b: &'a Builder,
    state: D,
    seed: Hash,
    counter: u64,
}
impl<'a> Channel<'a> {
    pub fn new(public: &mut Public<'a>, seed: &[F]) -> Self {
        let b = public.b;
        let ws: Vec<_> = seed.iter().map(|v| public.input(v.as_int())).collect();
        Self {
            b,
            state: digest(b, &ws),
            seed: H::hash_elements(seed).as_bytes(),
            counter: 0,
        }
    }
    pub fn merge(&mut self, root: Hash, input: D) {
        self.state = digest(self.b, &[self.state, input].concat());
        self.seed = *blake3::hash(&[self.seed, root].concat()).as_bytes();
        self.counter = 0;
    }
    fn challenge(&self, c: u64) -> (Hash, D) {
        let mut seed = self.seed.to_vec();
        seed.extend(c.to_le_bytes());
        let mut w = self.state.to_vec();
        w.push(self.b.add_constant_64(c));
        (*blake3::hash(&seed).as_bytes(), digest(self.b, &w))
    }
    pub fn draw(&mut self) -> Result<Q> {
        for _ in 0..1000 {
            self.counter += 1;
            let (h, w) = self.challenge(self.counter);
            let b = self.b;
            if let Some(x) = Q::from_random_bytes(&h[..16]) {
                Ext::read(b, &w).equal(Ext::constant(b, x), "field draw");
                return Ok(x);
            }
            let p = b.add_constant_64(0xffff_ffff_0000_0001);
            b.assert_true(
                "reject non-field draw",
                b.bor(b.icmp_uge(w[0], p), b.icmp_uge(w[1], p)),
            );
        }
        anyhow::bail!("exhausted field draws")
    }
    pub fn positions(mut self, nonce: u64, options: &ProofOptions) -> Result<Vec<usize>> {
        let b = self.b;
        let (h, w) = self.challenge(nonce);
        let mask = (1u64 << options.grinding_factor()) - 1;
        ensure!(auth::words(h)[0] & mask == 0, "bad nonce");
        b.assert_zero("query grinding", b.band(w[0], b.add_constant_64(mask)));
        self.seed = h;
        self.state = w;
        let mut positions = Vec::new();
        for index in 1..=options.num_queries() {
            let (raw, w) = self.challenge(index as u64);
            let p = auth::words(raw)[0] & 8191;
            b.assert_eq(
                "query position",
                b.band(w[0], b.add_constant_64(8191)),
                b.add_constant_64(p),
            );
            positions.push(p as usize);
        }
        positions.sort_unstable();
        positions.dedup();
        Ok(positions)
    }
}
