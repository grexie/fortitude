//! Signed FIP-107 openings against a previously authenticated CommRLast.
//! Eligibility, opportunity accounting and settlement remain external.
use super::*;
use fort_crypto::{verify_signature, PqKeypair, SigAlg};
const SIGNATURE: usize = 3309;
const HEADER: usize = 149;
const Q: usize = 32;

#[derive(Clone)]
pub struct Window {
    pub epoch: u64,
    pub cohort: u32,
    pub anchor: Node,
    pub beacon: Node,
}

fn post_hash(tag: &[u8], parts: &[&[u8]]) -> Node {
    // STORAGE-007: Domain-separated from production SHA3-256/KoalaBear PoSt (`fort:post:`).
    let mut h = Sha3_256::new()
        .chain_update(b"fort:post-bls:")
        .chain_update(tag)
        .chain_update(b":v2:");
    for part in parts {
        Digest::update(&mut h, part);
    }
    h.finalize().into()
}
impl Window {
    pub(super) fn schedule(
        &self,
        st: &Statement,
        key: &[u8],
        depth: usize,
    ) -> Result<(Vec<u8>, Vec<usize>)> {
        let c = &st.context;
        let reg_epoch = u64::from_le_bytes(c[112..120].try_into().unwrap());
        ensure!(
            self.cohort < 60
                && key.len() == 1952
                && c[40..72] == profile()
                && c[72..104] == hash(b"provider", &[key])
                && c[184] <= 1
                && ((c[184] == 0) == (c[185..217] == [0; 32]))
                && self.epoch > reg_epoch,
            "wrong cohort, profile, provider, assignment kind, or pre-registration epoch"
        );
        let ticket = hash(b"ticket", &[c]);
        let pc = hash(b"precommit", &[&ticket, &st.comm_c, &st.comm_r]);
        let epoch = self.epoch.to_le_bytes();
        let cohort = self.cohort.to_le_bytes();
        let seed = post_hash(
            b"challenge",
            &[
                &c[..72],
                &pc,
                &c[72..112],
                &st.comm_r,
                &epoch,
                &cohort,
                &self.anchor,
                &self.beacon,
            ],
        );
        let header = [&[1u8][..], &c[..72], &pc, &epoch, &cohort, &seed].concat();
        let mut xof = Shake256::default();
        Update::update(&mut xof, b"fort:post-bls:indices:v2:");
        Update::update(&mut xof, &seed);
        let mut stream = xof.finalize_xof();
        let mut indices = Vec::with_capacity(Q);
        for _ in 0..256 {
            let mut buf = [0; 4];
            XofReader::read(&mut stream, &mut buf);
            let index = (u32::from_le_bytes(buf) as usize) & ((1usize << (depth - 7)) - 1);
            if !indices.contains(&index) {
                indices.push(index);
            }
            if indices.len() == Q {
                return Ok((header, indices));
            }
        }
        anyhow::bail!("insufficient distinct region draws")
    }
    /// Caller must independently validate this window and registration.
    pub fn verify(&self, st: &Statement, key: &[u8], response: &[u8]) -> Result<()> {
        self.verify_at(st, key, response, DEPTH)
    }
    #[allow(deprecated)]
    pub(super) fn verify_at(
        &self,
        st: &Statement,
        key: &[u8],
        response: &[u8],
        depth: usize,
    ) -> Result<()> {
        let width = 4096 + (6 + 7 * (depth / 3 - 3)) * 32;
        ensure!(
            response.len() == HEADER + Q * width + SIGNATURE,
            "wrong response size"
        );
        let (header, indices) = self.schedule(st, key, depth)?;
        let (body, sig) = response.split_at(response.len() - SIGNATURE);
        ensure!(
            body[..HEADER] == header
                && verify_signature(SigAlg::MlDsa65, key, &post_hash(b"response", &[body]), sig),
            "invalid signed header or body"
        );
        for (idx, opening) in indices.into_iter().zip(body[HEADER..].chunks_exact(width)) {
            let mut nodes: Vec<Node> = opening[..4096]
                .chunks_exact(32)
                .map(|b| b.try_into().unwrap())
                .collect();
            for _ in 0..2 {
                nodes = nodes
                    .chunks_exact(8)
                    .map(|g| octary(g.try_into().unwrap()))
                    .collect::<Result<Vec<_>>>()?;
            }
            let mut siblings = opening[4096..]
                .chunks_exact(32)
                .map(|b| -> Node { b.try_into().unwrap() });
            let mut position = idx / 4;
            let pair = 2 * (idx % 4);
            let mut group = [[0u8; 32]; 8];
            for (j, n) in group.iter_mut().enumerate() {
                *n = if j == pair || j == pair + 1 {
                    nodes[j - pair]
                } else {
                    siblings.next().unwrap()
                };
            }
            let mut cur = octary(&group)?;
            for _ in 3..depth / 3 {
                for (j, n) in group.iter_mut().enumerate() {
                    *n = if j == position % 8 {
                        cur
                    } else {
                        siblings.next().unwrap()
                    };
                }
                cur = octary(&group)?;
                position /= 8;
            }
            ensure!(
                position == 0 && siblings.next().is_none() && cur == st.comm_r,
                "wrong replica opening"
            );
        }
        Ok(())
    }
}

impl Replica {
    pub fn respond(&self, w: &Window, key: &PqKeypair) -> Result<Vec<u8>> {
        ensure!(
            key.alg == SigAlg::MlDsa65,
            "wrong provider signing algorithm"
        );
        let (mut body, indices) = w.schedule(&self.statement, &key.pubkey, self.depth)?;
        body.reserve(Q * 5856 + SIGNATURE);
        for idx in indices {
            let mut region = [0; 4096];
            self.replicas.0[0].read_exact_at(&mut region, (idx as u64) * 4096)?;
            body.extend_from_slice(&region);
            let mut pos = idx * 2;
            for level in 2..self.depth / 3 {
                let skip = if level == 2 { 2 } else { 1 };
                for child in 0..8 {
                    if !(pos % 8..pos % 8 + skip).contains(&child) {
                        body.extend_from_slice(&read(
                            &self.replicas.0[level],
                            pos / 8 * 8 + child,
                        )?);
                    }
                }
                pos /= 8;
            }
        }
        let signature = key.sign(&post_hash(b"response", &[&body]))?;
        body.extend_from_slice(&signature);
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_replica_signed_readback() -> Result<()> {
        const SMALL: usize = 12;
        let key = PqKeypair::generate(SigAlg::MlDsa65)?;
        let (mut ctx, raw) = super::super::tests::input(SMALL);
        ctx[72..104].copy_from_slice(&hash(b"provider", &[&key.pubkey]));
        let dir = std::env::temp_dir().join(format!("fort-sdr-{}-post", std::process::id()));
        std::fs::create_dir(&dir)?;
        let _guard = super::super::tests::Scratch(dir.clone());
        let r = Replica::create(&dir, ctx, raw.as_slice(), SMALL)?;
        let st = r.statement(Stage::Commit {
            height: 3,
            delay: 2,
            window: 2,
            inclusion: 7,
            beacon: [4; 32],
        });
        let mut proofs = vec![];
        for stage in [Stage::Screen, st.stage.clone()] {
            let inputs = r
                .statement(stage.clone())
                .authenticate(SMALL, &r.open(stage)?)?;
            let proof = encoding::prove(inputs.clone())?;
            encoding::verify(&proof, inputs)?;
            proofs.push(proof);
        }
        let w = Window {
            epoch: 8,
            cohort: 13,
            anchor: [3; 32],
            beacon: [5; 32],
        };
        drop(r);
        let r = Replica::reopen_at(&dir, st.clone(), SMALL)?;
        let response = r.respond(&w, &key)?;
        let plan = Assignment {
            context: ctx,
            lost_provider: [9; 32],
            detected_height: 1,
            deadline_height: 8,
        };
        let mut read = Retention {
            expected_predecessor: [1; 32],
            accepted_height: 8,
            draw_height: 9,
            window: &w,
            provider: &key.pubkey,
            response: &response,
        };
        let check = |read: &Retention<'_>| {
            Replica::retained_at(&dir, &plan, st.clone(), &proofs[0], &proofs[1], read, SMALL)
        };
        check(&read)?;
        read.accepted_height = 6;
        assert!(check(&read).is_err());
        read.accepted_height = 9;
        read.draw_height = 10;
        assert!(check(&read).is_err());
        read.accepted_height = 8;
        read.draw_height = 8;
        assert!(check(&read).is_err());
        read.draw_height = 9;
        read.expected_predecessor = [7; 32];
        assert!(check(&read).is_err());
        read.expected_predecessor = [1; 32];
        eprintln!("both rounds, restart, independent predecessor, later signed retrieval and full recovery verified; pruning=false");
        let start = std::time::Instant::now();
        w.verify_at(&st, &key.pubkey, &response, SMALL)?;
        eprintln!("signed same-replica readback nodes=4096 regions=32 bytes={} verify_ms={} activation=false",response.len(),start.elapsed().as_millis());
        assert!(w.verify(&st, &key.pubkey, &response).is_err());
        let mut wrong = w.clone();
        wrong.epoch += 1;
        assert!(wrong.verify_at(&st, &key.pubkey, &response, SMALL).is_err());
        let mut unsigned = response.clone();
        unsigned[HEADER + 7] ^= 1;
        assert!(w.verify_at(&st, &key.pubkey, &unsigned, SMALL).is_err());
        // Corrupt the local file and request a fresh, correctly signed readback.
        OpenOptions::new()
            .write(true)
            .open(dir.join("replica"))?
            .write_all_at(&[0; 32], raw.len() as u64 - 32)?;
        assert!(check(&read).is_err());
        let corrupt = r.respond(&w, &key)?;
        assert!(w.verify_at(&st, &key.pubkey, &corrupt, SMALL).is_err());

        // STORAGE-007: Window::schedule MUST reject epoch <= reg_epoch and invalid sector kind > 1.
        let mut pre_reg_window = w.clone();
        pre_reg_window.epoch = 1; // == reg_epoch
        assert!(pre_reg_window.schedule(&st, &key.pubkey, SMALL).is_err());
        pre_reg_window.epoch = 0; // < reg_epoch
        assert!(pre_reg_window.schedule(&st, &key.pubkey, SMALL).is_err());
        let mut bad_kind_st = st.clone();
        bad_kind_st.context[184] = 2;
        assert!(w.schedule(&bad_kind_st, &key.pubkey, SMALL).is_err());
        Ok(())
    }
}
