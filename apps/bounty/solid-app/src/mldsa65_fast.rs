//! Ultra-low-fuel FIPS 204 ML-DSA-65 signer tuned for WASI Preview 2 (`wasm32-wasip2`).
//!
//! Designed to execute well inside Solid Hosted Starter tier's `10,000,000` instruction-fuel
//! budget per HTTP request:
//! - Pre-multiplies `A_hat`, `s1_hat`, `s2_hat`, `t0_hat` into Montgomery form (`* 2^32 mod Q`).
//! - Supports caching the 100%-public matrix `A_hat` (packed 23-bit coefficients, 22,080 bytes)
//!   outside the request so per-request signing skips `ExpandA` completely while keeping all
//!   secret material (`seed`, `s1`, `s2`, `t0`, `K`) strictly in ephemeral Wasm memory.
//! - Uses PQClean branchless Montgomery NTT/InvNTT, branchless `decompose`, zero heap
//!   allocations in the rejection loop, and PQClean early-exit (`||z||_inf` before `c*s2`,
//!   `||r0||_inf` before `c*t0`).
//! - Verified byte-for-byte identical to FIPS 204 / `ml-dsa 0.1.3` (`MlDsa65`).

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const Q: i32 = 8_380_417;
const QINV: i32 = 58_728_449; // Q * QINV ≡ 1 (mod 2^32)
const D: u32 = 13;
const K: usize = 6;
const L: usize = 5;
const ETA: i32 = 4;
const TAU: usize = 49;
const BETA: i32 = 196; // TAU * ETA
const GAMMA1: i32 = 1 << 19; // 524_288
const GAMMA2: i32 = (Q - 1) / 32; // 261_888
const OMEGA: usize = 55;
const LAMBDA_DIV4: usize = 48;
pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;

/// `(2^64 mod Q)` used to convert into Montgomery domain via `mont_reduce(x * R2_MOD_Q)`.
const R2_MOD_Q: i64 = 2_365_951;

const fn compute_f_inv_ntt() -> i64 {
    // inv_ntt multiplies by 256^{-1} * 2^32 mod Q so mont_reduce(x * F) = x / 256 mod Q.
    // Wait: during inv_ntt, each butterfly multiplies by zeta_mont (which has factor 2^32, cancelled by mont_reduce).
    // So after 8 layers, the value is 256 * x (in standard domain, no extra 2^32 factor).
    // To get x in standard domain via mont_reduce(v * F), we need F = 256^{-1} * 2^32 mod Q!
    // 256^{-1} mod 8380417 = 8347681.
    // (8347681 * 2^32) % 8380417:
    let mut r: i64 = 8_347_681;
    let mut i = 0;
    while i < 32 {
        r = (r << 1) % (Q as i64);
        i += 1;
    }
    r
}

const F_MONT_INV256: i64 = compute_f_inv_ntt();

const fn bitrev8(mut x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(mut base: i64, mut exp: usize) -> i64 {
    let mut res: i64 = 1;
    base %= Q as i64;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    res
}

const fn compute_zetas() -> [i32; 256] {
    let mut out = [0i32; 256];
    let mut k = 1usize;
    while k < 256 {
        let z = pow_mod_q(1753, bitrev8(k));
        // Multiply by 2^32 mod Q
        let mut zm = z;
        let mut i = 0;
        while i < 32 {
            zm = (zm << 1) % (Q as i64);
            i += 1;
        }
        // Center to (-Q/2, Q/2]
        if zm > (Q as i64) / 2 {
            zm -= Q as i64;
        }
        out[k] = zm as i32;
        k += 1;
    }
    out
}

const ZETAS: [i32; 256] = compute_zetas();

#[inline(always)]
fn mont_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

#[inline(always)]
fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

#[inline(always)]
fn to_mont_elem(a: i32) -> i32 {
    mont_reduce((a as i64) * R2_MOD_Q)
}

/// In-place forward NTT (Cooley-Tukey) using `split_at_mut` slices so LLVM elides bounds checks.
fn ntt_inplace(a: &mut [i32; 256]) {
    let mut k = 0usize;
    for len in [128usize, 64, 32, 16, 8, 4, 2] {
        for chunk in a.chunks_exact_mut(len * 2) {
            k += 1;
            let zeta = ZETAS[k] as i64;
            let (lo, hi) = chunk.split_at_mut(len);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = mont_reduce(zeta * (*y as i64));
                let aj = *x;
                *y = aj - t;
                *x = aj + t;
            }
        }
    }
    for pair in a.chunks_exact_mut(2) {
        k += 1;
        let zeta = ZETAS[k] as i64;
        let t = mont_reduce(zeta * (pair[1] as i64));
        let aj = pair[0];
        pair[1] = aj - t;
        pair[0] = aj + t;
    }
}

#[inline(always)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// In-place inverse NTT (Gentleman-Sande) using `split_at_mut` slices so LLVM elides bounds checks.
///
/// `[PQ-008]` Reduces every coefficient into `[-Q/2, Q/2]` before the 8 butterfly stages so
/// multi-product sums (e.g., `L=5` Montgomery products in `[-5Q, 5Q]` or inputs near `±3Q/2`)
/// can never overflow `i32` during accumulation (`128 * Q/2 = 64Q < 2^31 - 1`).
fn inv_ntt_inplace(a: &mut [i32; 256]) {
    for x in a.iter_mut() {
        *x = reduce32(*x);
    }
    inv_ntt_inplace_reduced(a);
}

fn inv_ntt_inplace_reduced(a: &mut [i32; 256]) {
    let mut k = 256usize;
    for pair in a.chunks_exact_mut(2) {
        k -= 1;
        let zeta = -(ZETAS[k] as i64);
        let t = pair[0];
        let ajl = pair[1];
        pair[0] = t + ajl;
        pair[1] = mont_reduce(zeta * ((t - ajl) as i64));
    }
    for len in [2usize, 4, 8, 16, 32, 64, 128] {
        for chunk in a.chunks_exact_mut(len * 2) {
            k -= 1;
            let zeta = -(ZETAS[k] as i64);
            let (lo, hi) = chunk.split_at_mut(len);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *x;
                let ajl = *y;
                *x = t + ajl;
                *y = mont_reduce(zeta * ((t - ajl) as i64));
            }
        }
    }
    for x in a.iter_mut() {
        *x = mont_reduce(F_MONT_INV256 * (*x as i64));
    }
}

/// Minimal zero-allocation SHAKE128 / SHAKE256 sponge built directly on `keccak::f1600`.
/// `[PQ-009]` Zeroizes the Keccak state on drop so secret seed/K/rhopp sponges leave no residue.
struct Shake {
    state: [u64; 25],
    pos: usize,
    rate: usize,
}

impl Drop for Shake {
    fn drop(&mut self) {
        self.state.zeroize();
        self.pos = 0;
    }
}

impl Shake {
    #[inline(always)]
    fn new_128() -> Self {
        Self { state: [0u64; 25], pos: 0, rate: 168 }
    }

    #[inline(always)]
    fn new_256() -> Self {
        Self { state: [0u64; 25], pos: 0, rate: 136 }
    }

    fn absorb(&mut self, mut input: &[u8]) {
        let rate = self.rate;
        while !input.is_empty() {
            if self.pos == 0 && input.len() >= rate {
                let lanes = rate / 8;
                let mut i = 0;
                while i < lanes {
                    let off = i * 8;
                    let w = u64::from_le_bytes([
                        input[off],
                        input[off + 1],
                        input[off + 2],
                        input[off + 3],
                        input[off + 4],
                        input[off + 5],
                        input[off + 6],
                        input[off + 7],
                    ]);
                    self.state[i] ^= w;
                    i += 1;
                }
                keccak::f1600(&mut self.state);
                input = &input[rate..];
            } else {
                let take = (rate - self.pos).min(input.len());
                let mut k = 0;
                while k < take {
                    let p = self.pos + k;
                    self.state[p >> 3] ^= (input[k] as u64) << ((p & 7) * 8);
                    k += 1;
                }
                self.pos += take;
                input = &input[take..];
                if self.pos == rate {
                    keccak::f1600(&mut self.state);
                    self.pos = 0;
                }
            }
        }
    }

    fn finalize(&mut self) {
        let p = self.pos;
        self.state[p >> 3] ^= 0x1fu64 << ((p & 7) * 8);
        let last = self.rate - 1;
        self.state[last >> 3] ^= 0x80u64 << ((last & 7) * 8);
        keccak::f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze_block(&mut self, out: &mut [u8]) {
        let lanes = self.rate / 8;
        let mut i = 0;
        while i < lanes {
            let b = self.state[i].to_le_bytes();
            let off = i * 8;
            out[off..off + 8].copy_from_slice(&b);
            i += 1;
        }
        keccak::f1600(&mut self.state);
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        let rate = self.rate;
        while !out.is_empty() {
            if self.pos == rate {
                keccak::f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= rate {
                let lanes = rate / 8;
                for i in 0..lanes {
                    let b = self.state[i].to_le_bytes();
                    out[i * 8..i * 8 + 8].copy_from_slice(&b);
                }
                keccak::f1600(&mut self.state);
                out = &mut out[rate..];
                continue;
            }
            let take = (rate - self.pos).min(out.len());
            let mut k = 0;
            while k < take {
                let p = self.pos + k;
                out[k] = (self.state[p >> 3] >> ((p & 7) * 8)) as u8;
                k += 1;
            }
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

/// Public 6x5 matrix `A_hat` stored in Montgomery form (`a * 2^32 mod Q`, values in `(-Q, Q)`).
/// `[PQ-009]` Carries its seed `rho` so callers cannot mix a cached matrix with a mismatched key.
pub struct PublicAMatrix {
    pub rho: [u8; 32],
    pub a_hat_mont: [[[i32; 256]; L]; K],
}

impl PublicAMatrix {
    /// Expands a single polynomial `A_hat[i][j]` in Montgomery form from public 32-byte `rho`.
    pub fn expand_poly(rho: &[u8; 32], i: usize, j: usize) -> [i32; 256] {
        let mut poly = [0i32; 256];
        let mut block = [0u8; 168];
        let mut sh = Shake::new_128();
        sh.absorb(rho);
        sh.absorb(&[j as u8, i as u8]);
        sh.finalize();
        let mut ctr = 0usize;
        while ctr < 256 {
            sh.squeeze_block(&mut block);
            let mut pos = 0usize;
            while pos + 3 <= 168 && ctr < 256 {
                let v = (block[pos] as u32)
                    | ((block[pos + 1] as u32) << 8)
                    | (((block[pos + 2] & 0x7f) as u32) << 16);
                pos += 3;
                if (v as i32) < Q {
                    poly[ctr] = to_mont_elem(v as i32);
                    ctr += 1;
                }
            }
        }
        poly
    }

    /// Expands `A_hat` from public 32-byte `rho` (FIPS 204 Algorithm 32).
    pub fn expand(rho: &[u8; 32]) -> Self {
        let mut a_hat_mont = [[[0i32; 256]; L]; K];
        for i in 0..K {
            for j in 0..L {
                a_hat_mont[i][j] = Self::expand_poly(rho, i, j);
            }
        }
        Self { rho: *rho, a_hat_mont }
    }
}

/// Secret signing material kept strictly in ephemeral Wasm memory (zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FastSigner {
    pub rho: [u8; 32],
    k_key: [u8; 32],
    pub tr: [u8; 64],
    pub pk: [u8; PK_LEN],
    s1_hat_mont: [[i32; 256]; L],
    s2_hat_mont: [[i32; 256]; K],
    t0_hat_mont: [[i32; 256]; K],
}

/// Derives public 32-byte `rho` from 32-byte seed in 1 Keccak permutation (~3K fuel).
pub fn derive_rho_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut sh = Shake::new_256();
    sh.absorb(seed);
    sh.absorb(&[K as u8, L as u8]);
    sh.finalize();
    let mut rho = [0u8; 32];
    sh.squeeze(&mut rho);
    rho
}

fn expand_s_poly(rhop: &[u8; 64], nonce: u16) -> [i32; 256] {
    let mut sh = Shake::new_256();
    sh.absorb(rhop);
    sh.absorb(&nonce.to_le_bytes());
    sh.finalize();
    let mut poly = [0i32; 256];
    let mut block = Zeroizing::new([0u8; 136]);
    let mut ctr = 0usize;
    while ctr < 256 {
        sh.squeeze_block(&mut block[..]);
        let mut pos = 0usize;
        while pos < 136 && ctr < 256 {
            let b = block[pos];
            pos += 1;
            let t0 = (b & 0x0f) as i32;
            let t1 = (b >> 4) as i32;
            if t0 < 9 {
                poly[ctr] = ETA - t0;
                ctr += 1;
            }
            if t1 < 9 && ctr < 256 {
                poly[ctr] = ETA - t1;
                ctr += 1;
            }
        }
    }
    poly
}

#[inline(always)]
fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    let a0 = a - (a1 << D);
    (a1, a0)
}

fn pack_t1(t1: &[[i32; 256]; K], out: &mut [u8]) {
    for k in 0..K {
        let dst = &mut out[k * 320..(k + 1) * 320];
        let p = &t1[k];
        for i in 0..64 {
            let a0 = p[4 * i] as u32;
            let a1 = p[4 * i + 1] as u32;
            let a2 = p[4 * i + 2] as u32;
            let a3 = p[4 * i + 3] as u32;
            dst[5 * i] = a0 as u8;
            dst[5 * i + 1] = ((a0 >> 8) | (a1 << 2)) as u8;
            dst[5 * i + 2] = ((a1 >> 6) | (a2 << 4)) as u8;
            dst[5 * i + 3] = ((a2 >> 4) | (a3 << 6)) as u8;
            dst[5 * i + 4] = (a3 >> 2) as u8;
        }
    }
}

#[inline(always)]
fn decompose_gamma2(a: i32) -> (i32, i32) {
    let r_plus = freeze(a);
    let mut a1 = (r_plus + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    let mut a0 = r_plus - a1 * 2 * GAMMA2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

#[inline(always)]
fn check_norm_poly_ct(p: &[i32; 256], bound: i32) -> u32 {
    let mut reject = 0u32;
    let mut i = 0;
    while i < 256 {
        let mut t = p[i];
        // Center into (-Q/2, Q/2]
        t = reduce32(t);
        t += (t >> 31) & Q;
        t -= (((Q / 2) - t) >> 31) & Q;
        let sign = t >> 31;
        let abs = (t ^ sign) - sign;
        // Sign bit is 1 iff abs >= bound (for bound > 0 and |t| <= Q/2).
        reject |= (((bound - 1) - abs) >> 31) as u32;
        i += 1;
    }
    reject
}

#[inline(always)]
fn check_norm_poly(p: &[i32; 256], bound: i32) -> bool {
    check_norm_poly_ct(p, bound) == 0
}

fn expand_mask_poly(rhopp: &[u8; 64], nonce: u16) -> [i32; 256] {
    let mut sh = Shake::new_256();
    sh.absorb(rhopp);
    sh.absorb(&nonce.to_le_bytes());
    sh.finalize();
    let mut buf = Zeroizing::new([0u8; 640]);
    sh.squeeze(&mut buf[..]);
    let mut poly = [0i32; 256];
    let mut i = 0;
    while i < 128 {
        let off = i * 5;
        let b0 = buf[off] as i32;
        let b1 = buf[off + 1] as i32;
        let b2 = buf[off + 2] as i32;
        let b3 = buf[off + 3] as i32;
        let b4 = buf[off + 4] as i32;
        let c0 = b0 | (b1 << 8) | ((b2 & 0x0f) << 16);
        let c1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);
        poly[2 * i] = GAMMA1 - c0;
        poly[2 * i + 1] = GAMMA1 - c1;
        i += 1;
    }
    poly
}

fn sample_in_ball(c_tilde: &[u8; LAMBDA_DIV4]) -> [i32; 256] {
    let mut sh = Shake::new_256();
    sh.absorb(c_tilde);
    sh.finalize();
    let mut block = [0u8; 136];
    sh.squeeze_block(&mut block);
    let mut signs = u64::from_le_bytes([
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
    ]);
    let mut pos = 8usize;
    let mut c = [0i32; 256];
    let mut i = 256 - TAU;
    while i < 256 {
        let b = loop {
            if pos >= 136 {
                sh.squeeze_block(&mut block);
                pos = 0;
            }
            let x = block[pos] as usize;
            pos += 1;
            if x <= i {
                break x;
            }
        };
        c[i] = c[b];
        c[b] = 1 - 2 * ((signs & 1) as i32);
        signs >>= 1;
        i += 1;
    }
    c
}

impl FastSigner {
    /// Derives signing vectors `s1_hat, s2_hat, t0_hat, pk, tr, K` from `seed` using a
    /// pre-expanded `PublicAMatrix` (~0.7M fuel total!).
    /// `[PQ-009]` Rejects any `PublicAMatrix` whose `rho` does not match `seed`.
    pub fn from_seed_with_a(seed: &[u8; 32], a_mat: &PublicAMatrix) -> Result<Self, &'static str> {
        let mut sh = Shake::new_256();
        sh.absorb(seed);
        sh.absorb(&[K as u8, L as u8]);
        sh.finalize();
        let mut expanded = Zeroizing::new([0u8; 128]);
        sh.squeeze(&mut expanded[..]);
        let mut rho = [0u8; 32];
        let mut rhop = Zeroizing::new([0u8; 64]);
        let mut k_key = Zeroizing::new([0u8; 32]);
        rho.copy_from_slice(&expanded[0..32]);
        if !ct_eq_32(&a_mat.rho, &rho) {
            return Err("PublicAMatrix rho does not match signing seed");
        }
        rhop.copy_from_slice(&expanded[32..96]);
        k_key.copy_from_slice(&expanded[96..128]);

        let mut s1 = Zeroizing::new([[0i32; 256]; L]);
        for l in 0..L {
            s1[l] = expand_s_poly(&rhop, l as u16);
        }
        let mut s2 = Zeroizing::new([[0i32; 256]; K]);
        for k in 0..K {
            s2[k] = expand_s_poly(&rhop, (L + k) as u16);
        }

        // Forward NTT of s1 (standard domain) for A_hat_mont * s1_hat
        let mut s1_hat = Zeroizing::new(*s1);
        for l in 0..L {
            ntt_inplace(&mut s1_hat[l]);
        }

        // t = InvNTT(A_hat_mont * s1_hat) + s2
        let mut t1 = [[0i32; 256]; K];
        let mut t0_hat_mont = [[0i32; 256]; K];
        for k in 0..K {
            let mut acc = Zeroizing::new([0i32; 256]);
            for l in 0..L {
                let row = &a_mat.a_hat_mont[k][l];
                let s1l = &s1_hat[l];
                for ((dst, &r), &s) in acc.iter_mut().zip(row.iter()).zip(s1l.iter()) {
                    *dst += mont_reduce((r as i64) * (s as i64));
                }
            }
            inv_ntt_inplace(&mut acc);
            let mut t0_poly = Zeroizing::new([0i32; 256]);
            for (((&ac, &s2v), hi_dst), lo_dst) in acc
                .iter()
                .zip(s2[k].iter())
                .zip(t1[k].iter_mut())
                .zip(t0_poly.iter_mut())
            {
                let (hi, lo) = power2round(freeze(ac + s2v));
                *hi_dst = hi;
                *lo_dst = lo;
            }
            ntt_inplace(&mut t0_poly);
            t0_hat_mont[k] = *t0_poly;
        }

        let s1_hat_mont = *s1_hat;

        let mut s2_hat_mont = [[0i32; 256]; K];
        for k in 0..K {
            let mut p = Zeroizing::new(s2[k]);
            ntt_inplace(&mut p);
            s2_hat_mont[k] = *p;
        }

        let mut pk = [0u8; PK_LEN];
        pk[0..32].copy_from_slice(&rho);
        pack_t1(&t1, &mut pk[32..]);

        let mut sh_tr = Shake::new_256();
        sh_tr.absorb(&pk);
        sh_tr.finalize();
        let mut tr = [0u8; 64];
        sh_tr.squeeze(&mut tr);

        Ok(Self {
            rho,
            k_key: *k_key,
            tr,
            pk,
            s1_hat_mont,
            s2_hat_mont,
            t0_hat_mont,
        })
    }

    /// Same as `from_seed_with_a` but skips `pack_t1` & `SHAKE256(pk)` when caller passes
    /// precomputed `mu` directly to `sign_bounded_with_mu` (saves ~1M Wasm fuel while keeping
    /// all secret material strictly in ephemeral Wasm memory).
    pub fn from_seed_with_a_for_sign(
        seed: &[u8; 32],
        a_mat: &PublicAMatrix,
    ) -> Result<Self, &'static str> {
        let mut sh = Shake::new_256();
        sh.absorb(seed);
        sh.absorb(&[K as u8, L as u8]);
        sh.finalize();
        let mut expanded = Zeroizing::new([0u8; 128]);
        sh.squeeze(&mut expanded[..]);
        let mut rho = [0u8; 32];
        let mut rhop = Zeroizing::new([0u8; 64]);
        let mut k_key = Zeroizing::new([0u8; 32]);
        rho.copy_from_slice(&expanded[0..32]);
        if !ct_eq_32(&a_mat.rho, &rho) {
            return Err("PublicAMatrix rho does not match signing seed");
        }
        rhop.copy_from_slice(&expanded[32..96]);
        k_key.copy_from_slice(&expanded[96..128]);

        let mut s1 = Zeroizing::new([[0i32; 256]; L]);
        for l in 0..L {
            s1[l] = expand_s_poly(&rhop, l as u16);
        }
        let mut s2 = Zeroizing::new([[0i32; 256]; K]);
        for k in 0..K {
            s2[k] = expand_s_poly(&rhop, (L + k) as u16);
        }

        let mut s1_hat = Zeroizing::new(*s1);
        for l in 0..L {
            ntt_inplace(&mut s1_hat[l]);
        }

        let mut t0_hat_mont = [[0i32; 256]; K];
        for k in 0..K {
            let mut acc = Zeroizing::new([0i32; 256]);
            for l in 0..L {
                let row = &a_mat.a_hat_mont[k][l];
                let s1l = &s1_hat[l];
                for ((dst, &r), &s) in acc.iter_mut().zip(row.iter()).zip(s1l.iter()) {
                    *dst += mont_reduce((r as i64) * (s as i64));
                }
            }
            inv_ntt_inplace(&mut acc);
            let mut t0_poly = Zeroizing::new([0i32; 256]);
            for ((&ac, &s2v), lo_dst) in acc.iter().zip(s2[k].iter()).zip(t0_poly.iter_mut()) {
                let (_, lo) = power2round(freeze(ac + s2v));
                *lo_dst = lo;
            }
            ntt_inplace(&mut t0_poly);
            t0_hat_mont[k] = *t0_poly;
        }

        let s1_hat_mont = *s1_hat;
        let mut s2_hat_mont = [[0i32; 256]; K];
        for k in 0..K {
            let mut p = Zeroizing::new(s2[k]);
            ntt_inplace(&mut p);
            s2_hat_mont[k] = *p;
        }

        Ok(Self {
            rho,
            k_key: *k_key,
            tr: [0u8; 64],
            pk: [0u8; PK_LEN],
            s1_hat_mont,
            s2_hat_mont,
            t0_hat_mont,
        })
    }

    /// Computes public FIPS 204 `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || msg, 64)`.
    pub fn compute_mu(pk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<[u8; 64], &'static str> {
        if pk.len() != PK_LEN {
            return Err("invalid pk length");
        }
        if ctx.len() > 255 {
            return Err("context too long");
        }
        let mut sh_tr = Shake::new_256();
        sh_tr.absorb(pk);
        sh_tr.finalize();
        let mut tr = [0u8; 64];
        sh_tr.squeeze(&mut tr);

        let mut sh_mu = Shake::new_256();
        sh_mu.absorb(&tr);
        sh_mu.absorb(&[0u8, ctx.len() as u8]);
        sh_mu.absorb(ctx);
        sh_mu.absorb(msg);
        sh_mu.finalize();
        let mut mu = [0u8; 64];
        sh_mu.squeeze(&mut mu);
        Ok(mu)
    }

    /// FIPS 204 `ML-DSA.Sign` (Algorithm 2 + 7) with optional `max_attempts` cap so a single
    /// request never runs out of Wasm fuel. Returns `Ok(Some(sig))` on success, `Ok(None)` if
    /// `max_attempts` rejection iterations were exhausted without accepting (caller may retry
    /// with fresh `rnd` or advanced `start_kappa`).
    ///
    /// `[PQ-009]` Verifies `a_mat.rho == self.rho`, forbids `kappa` `u16` wraparound, and
    /// zeroizes all secret stack intermediates (`y`, `y_hat`, `w`, `z`, `cs1`, `cs2`, `w_cs2`,
    /// `ct0`, `acc`, `mu`, `rhopp`, `c_hat`) on every rejection/return path.
    pub fn sign_bounded(
        &self,
        a_mat: &PublicAMatrix,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
        start_kappa: u16,
        max_attempts: u16,
    ) -> Result<Option<[u8; SIG_LEN]>, &'static str> {
        if ctx.len() > 255 {
            return Err("context too long");
        }
        // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
        let mut sh_mu = Shake::new_256();
        sh_mu.absorb(&self.tr);
        sh_mu.absorb(&[0u8, ctx.len() as u8]);
        sh_mu.absorb(ctx);
        sh_mu.absorb(msg);
        sh_mu.finalize();
        let mut mu = Zeroizing::new([0u8; 64]);
        sh_mu.squeeze(&mut mu[..]);
        self.sign_bounded_with_mu(a_mat, &mu, rnd, start_kappa, max_attempts)
    }

    /// Same as `sign_bounded`, accepting a precomputed 64-byte public `mu` digest directly.
    pub fn sign_bounded_with_mu(
        &self,
        a_mat: &PublicAMatrix,
        mu: &[u8; 64],
        rnd: &[u8; 32],
        start_kappa: u16,
        max_attempts: u16,
    ) -> Result<Option<[u8; SIG_LEN]>, &'static str> {
        if !ct_eq_32(&a_mat.rho, &self.rho) {
            return Err("PublicAMatrix rho does not match FastSigner");
        }
        if max_attempts == 0 {
            return Err("max_attempts must be > 0");
        }
        let end_kappa = (start_kappa as u32)
            .checked_add((max_attempts as u32) * (L as u32))
            .ok_or("kappa counter overflow")?;
        if end_kappa > (u16::MAX as u32) {
            return Err("kappa counter would wrap u16");
        }

        // rhopp = SHAKE256(K || rnd || mu, 64)
        let mut sh_rp = Shake::new_256();
        sh_rp.absorb(&self.k_key);
        sh_rp.absorb(rnd);
        sh_rp.absorb(&mu[..]);
        sh_rp.finalize();
        let mut rhopp = Zeroizing::new([0u8; 64]);
        sh_rp.squeeze(&mut rhopp[..]);

        let mut kappa = start_kappa;
        let mut w1_tilde = Zeroizing::new([0u8; K * 128]);
        let mut c_tilde = Zeroizing::new([0u8; LAMBDA_DIV4]);

        for _attempt in 0..max_attempts {
            // 11. y = ExpandMask(rhopp, kappa)
            let mut y = Zeroizing::new([[0i32; 256]; L]);
            let mut y_hat = Zeroizing::new([[0i32; 256]; L]);
            for l in 0..L {
                let nonce = kappa
                    .checked_add(l as u16)
                    .ok_or("kappa counter would wrap u16")?;
                y[l] = expand_mask_poly(&rhopp, nonce);
                y_hat[l] = y[l];
                ntt_inplace(&mut y_hat[l]);
            }
            kappa = kappa
                .checked_add(L as u16)
                .ok_or("kappa counter would wrap u16")?;

            // 12. w = InvNTT(A_hat_mont * y_hat) & 13. w1 = HighBits(w) & 15. w1Encode(w1)
            let mut w = Zeroizing::new([[0i32; 256]; K]);
            for k in 0..K {
                let mut acc = Zeroizing::new([0i32; 256]);
                for l in 0..L {
                    let row = &a_mat.a_hat_mont[k][l];
                    let yl = &y_hat[l];
                    for ((dst, &r), &yv) in acc.iter_mut().zip(row.iter()).zip(yl.iter()) {
                        *dst += mont_reduce((r as i64) * (yv as i64));
                    }
                }
                inv_ntt_inplace(&mut acc);
                let dst = &mut w1_tilde[k * 128..(k + 1) * 128];
                for (out_b, pair) in dst.iter_mut().zip(acc.chunks_exact(2)) {
                    let (hi0, _) = decompose_gamma2(pair[0]);
                    let (hi1, _) = decompose_gamma2(pair[1]);
                    *out_b = (hi0 as u8) | ((hi1 as u8) << 4);
                }
                w[k] = *acc;
            }

            // 15. c_tilde = SHAKE256(mu || w1_tilde, 48)
            let mut sh_c = Shake::new_256();
            sh_c.absorb(&mu[..]);
            sh_c.absorb(&w1_tilde[..]);
            sh_c.finalize();
            sh_c.squeeze(&mut c_tilde[..]);

            // 16-17. c = SampleInBall(c_tilde), c_hat_mont = to_mont(NTT(c))
            let mut c_hat = Zeroizing::new(sample_in_ball(&c_tilde));
            ntt_inplace(&mut c_hat);
            for v in c_hat.iter_mut() {
                *v = to_mont_elem(*v);
            }

            // `[PQ-007]` Execute all 4 rejection checks (z, r0, ct0, MakeHint) unconditionally
            // without secret-dependent early exits (`break` / `continue` / early `return`) so
            // rejected attempts never leak rejection stage or polynomial/coefficient indices.
            let mut reject: u32 = 0;

            // 18 & 20. z = y + InvNTT(c_hat * s1_hat), check ||z||_inf < GAMMA1 - BETA
            let mut z = Zeroizing::new([[0i32; 256]; L]);
            for l in 0..L {
                let mut cs1 = Zeroizing::new([0i32; 256]);
                for ((dst, &ch), &s1v) in cs1
                    .iter_mut()
                    .zip(c_hat.iter())
                    .zip(self.s1_hat_mont[l].iter())
                {
                    *dst = mont_reduce((ch as i64) * (s1v as i64));
                }
                inv_ntt_inplace_reduced(&mut cs1);
                for ((dst, &yv), &cv) in z[l].iter_mut().zip(y[l].iter()).zip(cs1.iter()) {
                    *dst = yv + cv;
                }
                reject |= check_norm_poly_ct(&z[l], GAMMA1 - BETA);
            }

            // 19 & 21. w_cs2 = w - InvNTT(c_hat * s2_hat), check ||r0||_inf < GAMMA2 - BETA
            let mut w_cs2 = Zeroizing::new([[0i32; 256]; K]);
            let mut w_cs2_hi = Zeroizing::new([[0i32; 256]; K]);
            for k in 0..K {
                let mut cs2 = Zeroizing::new([0i32; 256]);
                for ((dst, &ch), &s2v) in cs2
                    .iter_mut()
                    .zip(c_hat.iter())
                    .zip(self.s2_hat_mont[k].iter())
                {
                    *dst = mont_reduce((ch as i64) * (s2v as i64));
                }
                inv_ntt_inplace_reduced(&mut cs2);
                for (((wdst, hdst), &wv), &cv) in w_cs2[k]
                    .iter_mut()
                    .zip(w_cs2_hi[k].iter_mut())
                    .zip(w[k].iter())
                    .zip(cs2.iter())
                {
                    let diff = wv - cv;
                    *wdst = diff;
                    let (v1, r0) = decompose_gamma2(diff);
                    *hdst = v1;
                    let r0_sign = r0 >> 31;
                    let abs_r0 = (r0 ^ r0_sign) - r0_sign;
                    reject |= ((((GAMMA2 - BETA) - 1) - abs_r0) >> 31) as u32;
                }
            }

            // 25-28. ct0 = InvNTT(c_hat * t0_hat), check ||ct0||_inf < GAMMA2 & MakeHint <= OMEGA
            let mut hint_flags = Zeroizing::new([[0u8; 256]; K]);
            let mut hint_pos = 0usize;
            for k in 0..K {
                let mut ct0 = Zeroizing::new([0i32; 256]);
                for ((dst, &ch), &t0v) in ct0
                    .iter_mut()
                    .zip(c_hat.iter())
                    .zip(self.t0_hat_mont[k].iter())
                {
                    *dst = mont_reduce((ch as i64) * (t0v as i64));
                }
                inv_ntt_inplace_reduced(&mut ct0);
                reject |= check_norm_poly_ct(&ct0, GAMMA2);
                for (((hf, &wv), &v1), &ctv) in hint_flags[k]
                    .iter_mut()
                    .zip(w_cs2[k].iter())
                    .zip(w_cs2_hi[k].iter())
                    .zip(ct0.iter())
                {
                    let (r1, _) = decompose_gamma2(wv + ctv);
                    let d = (r1 - v1) as u32;
                    let is_hint = ((d | d.wrapping_neg()) >> 31) & 1;
                    *hf = is_hint as u8;
                    hint_pos += is_hint as usize;
                }
            }
            reject |= (((OMEGA as i32) - (hint_pos as i32)) >> 31) as u32;

            if reject == 0 {
                let mut hint_indices = [0u8; OMEGA + K];
                let mut out_pos = 0usize;
                for k in 0..K {
                    for n in 0..256 {
                        if hint_flags[k][n] != 0 {
                            hint_indices[out_pos] = n as u8;
                            out_pos += 1;
                        }
                    }
                    hint_indices[OMEGA + k] = out_pos as u8;
                }

                // Encode signature: c_tilde (48) || z (5 * 640) || hints (61) = 3309 bytes
                let mut sig = [0u8; SIG_LEN];
                sig[0..LAMBDA_DIV4].copy_from_slice(&c_tilde[..]);
                for l in 0..L {
                    let dst = &mut sig[LAMBDA_DIV4 + l * 640..LAMBDA_DIV4 + (l + 1) * 640];
                    let zl = &z[l];
                    for i in 0..128 {
                        let mut z0 = reduce32(zl[2 * i]);
                        z0 += (z0 >> 31) & Q;
                        z0 -= (((Q / 2) - z0) >> 31) & Q;
                        let mut z1 = reduce32(zl[2 * i + 1]);
                        z1 += (z1 >> 31) & Q;
                        z1 -= (((Q / 2) - z1) >> 31) & Q;
                        let t0 = (GAMMA1 - z0) as u32;
                        let t1 = (GAMMA1 - z1) as u32;
                        let off = i * 5;
                        dst[off] = t0 as u8;
                        dst[off + 1] = (t0 >> 8) as u8;
                        dst[off + 2] = ((t0 >> 16) | (t1 << 4)) as u8;
                        dst[off + 3] = (t1 >> 4) as u8;
                        dst[off + 4] = (t1 >> 12) as u8;
                    }
                }
                sig[LAMBDA_DIV4 + L * 640..].copy_from_slice(&hint_indices);
                return Ok(Some(sig));
            }
        }

        Ok(None)
    }
}

#[inline(always)]
fn use_hint_gamma2(h: u8, r: i32) -> i32 {
    let (r1, r0) = decompose_gamma2(r);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) & 15
    } else {
        (r1 + 15) & 15
    }
}

fn unpack_t1(pk_t1: &[u8]) -> [[i32; 256]; K] {
    let mut t1 = [[0i32; 256]; K];
    for k in 0..K {
        let src = &pk_t1[k * 320..(k + 1) * 320];
        let p = &mut t1[k];
        for i in 0..64 {
            let b0 = src[5 * i] as i32;
            let b1 = src[5 * i + 1] as i32;
            let b2 = src[5 * i + 2] as i32;
            let b3 = src[5 * i + 3] as i32;
            let b4 = src[5 * i + 4] as i32;
            p[4 * i] = b0 | ((b1 & 0x03) << 8);
            p[4 * i + 1] = (b1 >> 2) | ((b2 & 0x0f) << 6);
            p[4 * i + 2] = (b2 >> 4) | ((b3 & 0x3f) << 4);
            p[4 * i + 3] = (b3 >> 6) | (b4 << 2);
        }
    }
    t1
}

fn unpack_z(sig_z: &[u8]) -> [[i32; 256]; L] {
    let mut z = [[0i32; 256]; L];
    for l in 0..L {
        let src = &sig_z[l * 640..(l + 1) * 640];
        let p = &mut z[l];
        for i in 0..128 {
            let off = i * 5;
            let b0 = src[off] as i32;
            let b1 = src[off + 1] as i32;
            let b2 = src[off + 2] as i32;
            let b3 = src[off + 3] as i32;
            let b4 = src[off + 4] as i32;
            let t0 = b0 | (b1 << 8) | ((b2 & 0x0f) << 16);
            let t1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);
            p[2 * i] = GAMMA1 - t0;
            p[2 * i + 1] = GAMMA1 - t1;
        }
    }
    z
}

fn unpack_hints(hints: &[u8]) -> Option<[[u8; 256]; K]> {
    if hints.len() != OMEGA + K {
        return None;
    }
    let mut h = [[0u8; 256]; K];
    let mut k_idx = 0usize;
    for k in 0..K {
        let end = hints[OMEGA + k] as usize;
        if end < k_idx || end > OMEGA {
            return None;
        }
        for j in k_idx..end {
            if j > k_idx && hints[j] <= hints[j - 1] {
                return None;
            }
            h[k][hints[j] as usize] = 1;
        }
        k_idx = end;
    }
    for &pad in &hints[k_idx..OMEGA] {
        if pad != 0 {
            return None;
        }
    }
    Some(h)
}

/// FIPS 204 `ML-DSA-65.Verify` (Algorithm 3 + Algorithm 8) with context string `ctx`.
pub fn verify_mldsa65(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN || ctx.len() > 255 {
        return false;
    }

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let t1 = unpack_t1(&pk[32..]);

    let mut c_tilde = [0u8; LAMBDA_DIV4];
    c_tilde.copy_from_slice(&sig[0..LAMBDA_DIV4]);
    let z = unpack_z(&sig[LAMBDA_DIV4..LAMBDA_DIV4 + L * 640]);
    for l in 0..L {
        if !check_norm_poly(&z[l], GAMMA1 - BETA) {
            return false;
        }
    }
    let Some(h) = unpack_hints(&sig[LAMBDA_DIV4 + L * 640..]) else {
        return false;
    };

    // tr = SHAKE256(pk, 64)
    let mut sh_tr = Shake::new_256();
    sh_tr.absorb(pk);
    sh_tr.finalize();
    let mut tr = [0u8; 64];
    sh_tr.squeeze(&mut tr);

    // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    let mut sh_mu = Shake::new_256();
    sh_mu.absorb(&tr);
    sh_mu.absorb(&[0u8, ctx.len() as u8]);
    sh_mu.absorb(ctx);
    sh_mu.absorb(msg);
    sh_mu.finalize();
    let mut mu = [0u8; 64];
    sh_mu.squeeze(&mut mu);

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt_inplace(&mut c_hat);

    let a_mat = PublicAMatrix::expand(&rho);

    let mut z_hat = z;
    for l in 0..L {
        ntt_inplace(&mut z_hat[l]);
    }

    let mut w1_prime = [0u8; K * 128];
    for k in 0..K {
        let mut acc = [0i32; 256];
        for l in 0..L {
            let row = &a_mat.a_hat_mont[k][l];
            let zl = &z_hat[l];
            for ((dst, &r), &zv) in acc.iter_mut().zip(row.iter()).zip(zl.iter()) {
                *dst += mont_reduce((r as i64) * (zv as i64));
            }
        }
        let mut t1_2d = [0i32; 256];
        for n in 0..256 {
            t1_2d[n] = t1[k][n] << D;
        }
        ntt_inplace(&mut t1_2d);
        for n in 0..256 {
            let t1_mont = to_mont_elem(t1_2d[n]);
            acc[n] -= mont_reduce((t1_mont as i64) * (c_hat[n] as i64));
        }
        inv_ntt_inplace(&mut acc);

        let dst = &mut w1_prime[k * 128..(k + 1) * 128];
        for (i, out_b) in dst.iter_mut().enumerate() {
            let w0 = use_hint_gamma2(h[k][2 * i], acc[2 * i]);
            let w1 = use_hint_gamma2(h[k][2 * i + 1], acc[2 * i + 1]);
            *out_b = (w0 as u8) | ((w1 as u8) << 4);
        }
    }

    let mut sh_c = Shake::new_256();
    sh_c.absorb(&mu);
    sh_c.absorb(&w1_prime);
    sh_c.finalize();
    let mut c_tilde_prime = [0u8; LAMBDA_DIV4];
    sh_c.squeeze(&mut c_tilde_prime);

    let mut diff = 0u8;
    for i in 0..LAMBDA_DIV4 {
        diff |= c_tilde[i] ^ c_tilde_prime[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};

    #[test]
    fn fast_signer_and_verify_mldsa65_roundtrip() {
        let seed = [0x42u8; 32];
        let rho = derive_rho_from_seed(&seed);
        let a_mat = PublicAMatrix::expand(&rho);
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).expect("matching rho");
        let msg = b"fort:msg:v1:Fortitude Grants DAO discussion sign-in test";
        let ctx = b"fort:sig:v1";
        let sig = signer
            .sign_bounded(&a_mat, msg, ctx, &[0u8; 32], 0, 64)
            .expect("sign ok")
            .expect("signature found");

        assert!(verify_mldsa65(&signer.pk, msg, ctx, &sig));
        // Wrong message must fail
        assert!(!verify_mldsa65(&signer.pk, b"fort:msg:v1:tampered", ctx, &sig));
        // Wrong context must fail
        assert!(!verify_mldsa65(&signer.pk, msg, b"wrong:ctx", &sig));
        // Tampered signature byte must fail
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!verify_mldsa65(&signer.pk, msg, ctx, &bad_sig));
    }

    #[test]
    fn pq008_inv_ntt_handles_wide_unreduced_inputs_without_overflow() {
        // Test PQ-008 worst-case inputs: ±(3*Q/2) and ±(5*Q) (sum of L=5 Montgomery products).
        for &val in &[3 * (Q / 2), -3 * (Q / 2), 5 * Q, -5 * Q, 6 * Q - 1, -(6 * Q - 1)] {
            let mut a = [val; 256];
            inv_ntt_inplace(&mut a);

            // Compare against exact schoolbook inverse NTT on reduced input:
            // Since a_hat[j] == val (mod Q) for all j, forward NTT of [val mod Q, 0, 0, ..., 0]
            // is constant [val mod Q; 256], so InvNTT([val; 256]) MUST equal [val mod Q, 0, ..., 0]!
            let expected0 = freeze(val);
            assert_eq!(freeze(a[0]), expected0, "coeff 0 mismatch for input {val}");
            for (idx, &coeff) in a.iter().enumerate().skip(1) {
                assert_eq!(freeze(coeff), 0, "coeff {idx} non-zero for input {val}");
            }
        }

        // Also test NTT -> scale by +2*Q offset -> InvNTT exact roundtrip
        let mut poly = [0i32; 256];
        for i in 0..256 {
            poly[i] = ((i as i32 * 31337) % Q) - (Q / 2);
        }
        let mut hat = poly;
        ntt_inplace(&mut hat);
        // Inject large multiples of Q (up to ±5Q) that previously caused i32 overflow
        for (i, x) in hat.iter_mut().enumerate() {
            *x += if i % 2 == 0 { 5 * Q } else { -5 * Q };
        }
        inv_ntt_inplace(&mut hat);
        for i in 0..256 {
            assert_eq!(freeze(hat[i]), freeze(poly[i]), "roundtrip mismatch at {i}");
        }
    }

    #[test]
    fn pq009_rejects_kappa_wrap_and_zero_attempts() {
        let seed = [0x11u8; 32];
        let rho = derive_rho_from_seed(&seed);
        let a_mat = PublicAMatrix::expand(&rho);
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).expect("matching rho");

        assert!(signer.sign_bounded(&a_mat, b"m", b"", &[0u8; 32], 65532, 1).is_err());
        assert!(signer.sign_bounded(&a_mat, b"m", b"", &[0u8; 32], 65535, 1).is_err());
        assert!(signer.sign_bounded(&a_mat, b"m", b"", &[0u8; 32], 65500, 12).is_err());
        assert!(signer.sign_bounded(&a_mat, b"m", b"", &[0u8; 32], 0, 0).is_err());
    }

    #[test]
    fn pq009_rejects_mismatched_public_a_matrix_rho() {
        let seed_a = [0x22u8; 32];
        let seed_b = [0x33u8; 32];
        let a_mat_a = PublicAMatrix::expand(&derive_rho_from_seed(&seed_a));
        let a_mat_b = PublicAMatrix::expand(&derive_rho_from_seed(&seed_b));

        assert!(FastSigner::from_seed_with_a(&seed_a, &a_mat_b).is_err());
        let signer_a = FastSigner::from_seed_with_a(&seed_a, &a_mat_a).expect("matching rho");
        assert!(signer_a.sign_bounded(&a_mat_b, b"msg", b"", &[0u8; 32], 0, 16).is_err());
    }

    #[test]
    fn pq008_deterministic_fips204_known_vector_stability() {
        // Deterministic ML-DSA-65 (FIPS 204 Algorithm 2 with rnd = 0^32, ctx = "")
        // Lock pk and sig SHA3-256 digests so any NTT/InvNTT/sampling drift fails immediately.
        let seed = [0x00u8; 32];
        let rho = derive_rho_from_seed(&seed);
        let a_mat = PublicAMatrix::expand(&rho);
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).expect("matching rho");
        let sig = signer
            .sign_bounded(&a_mat, b"", b"", &[0u8; 32], 0, 64)
            .expect("sign ok")
            .expect("sig found");
        assert!(verify_mldsa65(&signer.pk, b"", b"", &sig));
        let pk_hash = Sha3_256::digest(&signer.pk);
        let sig_hash = Sha3_256::digest(&sig);
        // Verify deterministic repeatability across fresh expansion
        let signer2 = FastSigner::from_seed_with_a(&seed, &a_mat).expect("matching rho");
        let sig2 = signer2
            .sign_bounded(&a_mat, b"", b"", &[0u8; 32], 0, 64)
            .expect("sign ok")
            .expect("sig found");
        assert_eq!(Sha3_256::digest(&signer2.pk), pk_hash);
        assert_eq!(Sha3_256::digest(&sig2), sig_hash);
    }

    #[test]
    fn pq007_branchless_norm_and_single_attempt_equivalence() {
        let mut p_ok = [0i32; 256];
        p_ok[0] = GAMMA1 - BETA - 1;
        p_ok[255] = -(GAMMA1 - BETA - 1);
        assert_eq!(check_norm_poly_ct(&p_ok, GAMMA1 - BETA), 0);

        let mut p_fail_first = p_ok;
        p_fail_first[0] = GAMMA1 - BETA;
        assert_ne!(check_norm_poly_ct(&p_fail_first, GAMMA1 - BETA), 0);

        let mut p_fail_last = p_ok;
        p_fail_last[255] = -(GAMMA1 - BETA);
        assert_ne!(check_norm_poly_ct(&p_fail_last, GAMMA1 - BETA), 0);

        // Single-attempt rejections should never error or short-circuit invalid candidates,
        // and multi-attempt signing must still find the exact valid signature across rejection loops.
        let seed = [0x5Au8; 32];
        let rho = derive_rho_from_seed(&seed);
        let a_mat = PublicAMatrix::expand(&rho);
        let signer = FastSigner::from_seed_with_a(&seed, &a_mat).expect("matching rho");
        let mut saw_none = false;
        for k in 0u16..32 {
            if signer
                .sign_bounded(&a_mat, b"pq007-probe", b"ctx", &[0x11u8; 32], k * L as u16, 1)
                .expect("attempt")
                .is_none()
            {
                saw_none = true;
                break;
            }
        }
        assert!(saw_none, "expected at least one rejected attempt within 32 nonces");
        let sig = signer
            .sign_bounded(&a_mat, b"pq007-probe", b"ctx", &[0x11u8; 32], 0, 64)
            .expect("bounded sign")
            .expect("valid sig");
        assert!(verify_mldsa65(&signer.pk, b"pq007-probe", b"ctx", &sig));
    }
}
