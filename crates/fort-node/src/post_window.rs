//! FIP-107 observation verifier. The scheduler supplies independently verified
//! finality and opportunity data. No capacity, fault or pruning authority.
use crate::{
    derive_fip107_region_indices, Fip106SectorRecord, PostAuditOutcome, PostAuditPipeline,
    PostVerifyJob,
};
use anyhow::{ensure, Result};
use sha3::{Digest, Sha3_256};

pub struct PostWindow {
    header: [u8; 149],
    indices: [u32; 32],
    provider: Vec<u8>,
    root: [u8; 32],
}
impl PostWindow {
    /// Freeze before reading any response. Validate membership, assigned cohort
    /// and the two finalised randomness inputs outside this local primitive.
    pub fn derive(
        r: &Fip106SectorRecord,
        epoch: u64,
        cohort: u32,
        anchor: [u8; 32],
        beacon: [u8; 32],
    ) -> Result<Self> {
        ensure!(
            cohort < 60 && epoch > r.reg_epoch && r.kind <= 1,
            "ineligible observation"
        );
        let (_, ctx, _, pc) = r.derive_ids()?;
        let seed: [u8; 32] = Sha3_256::new()
            .chain_update(b"fort:post:challenge:v2:")
            .chain_update(&ctx[..72])
            .chain_update(pc)
            .chain_update(&ctx[72..112])
            .chain_update(r.comm_r)
            .chain_update(epoch.to_le_bytes())
            .chain_update(cohort.to_le_bytes())
            .chain_update(anchor)
            .chain_update(beacon)
            .finalize()
            .into();
        let indices = derive_fip107_region_indices(&seed, 0x7fffff)
            .ok_or_else(|| anyhow::anyhow!("unassessed draw"))?;
        let mut header = [0u8; 149];
        header[0] = 1;
        header[1..73].copy_from_slice(&ctx[..72]);
        header[73..105].copy_from_slice(&pc);
        header[105..113].copy_from_slice(&epoch.to_le_bytes());
        header[113..117].copy_from_slice(&cohort.to_le_bytes());
        header[117..].copy_from_slice(&seed);
        Ok(Self {
            header,
            indices,
            provider: r.provider_pubkey.clone(),
            root: r.comm_r,
        })
    }
    pub fn header(&self) -> &[u8; 149] {
        &self.header
    }
    pub fn indices(&self) -> [u32; 32] {
        self.indices
    }
    fn matches(&self, j: &PostVerifyJob) -> bool {
        j.response_bytes.starts_with(&self.header)
            && j.provider_pubkey == self.provider
            && j.expected_comm_r == Some(self.root)
            && j.region_indices == Some(self.indices)
            && j.required_opportunities > 0
    }
    /// Reject mismatched frames before hashing or queue admission. The job's
    /// timing fields must be supplied by the observer, never by the provider.
    pub fn submit(
        &self,
        pipe: &PostAuditPipeline,
        job: PostVerifyJob,
    ) -> Result<tokio::sync::oneshot::Receiver<([u8; 32], PostAuditOutcome)>, &'static str> {
        if !self.matches(&job) {
            return Err("response outside scheduled obligation");
        }
        pipe.try_submit(job)
    }
}

#[test]
fn published_107_draw_and_replay_boundaries() {
    let r = Fip106SectorRecord {
        chain_id: 4080,
        genesis_hash: [0x22; 32],
        profile: [0x33; 32],
        provider_pubkey: vec![0x11; 1952],
        sector_number: 42,
        reg_epoch: 7,
        reg_anchor: [0x44; 32],
        beacon_0: [0x55; 32],
        kind: 1,
        assignment_id: [0x66; 32],
        comm_d: [7; 32],
        comm_c: [8; 32],
        comm_r: [9; 32],
        replaces_pc_id: [0; 32],
        precommit_height: 100,
        min_delay: 3,
        prove_window: 2,
    };
    let derive = |ep, c, a| PostWindow::derive(&r, ep, c, [a; 32], [0xcc; 32]);
    let w = derive(8, 3, 0xbb).unwrap();
    assert_eq!(
        hex::encode(&w.header()[117..]),
        "f6f9f1fadb55cf66673ea6e5b3a4e050109b28b801ed22f5faca23e0b8dcb098"
    );
    assert_eq!(
        w.indices(),
        [
            7261418, 2336625, 1520677, 810623, 705761, 3501661, 5463533, 6875049, 7955141, 679128,
            627655, 4214737, 6964512, 3429176, 3181263, 462824, 3454900, 7763384, 8111059, 4598724,
            6581491, 4001751, 4873356, 7941594, 2483245, 5554050, 5196974, 8950, 623057, 3202080,
            4731007, 7032353
        ]
    );
    assert!(derive(7, 3, 0xbb).is_err() && derive(8, 60, 0xbb).is_err());
    let mut job = PostVerifyJob {
        response_bytes: w.header().to_vec(),
        provider_pubkey: r.provider_pubkey.clone(),
        expected_comm_r: Some(r.comm_r),
        region_indices: Some(w.indices()),
        arrived_slot: 1,
        close_slot: 2,
        valid_opportunities: 24,
        required_opportunities: 18,
        enqueued_at: None,
    };
    assert!(w.matches(&job));
    assert!(!derive(9, 3, 0xbb).unwrap().matches(&job));
    assert!(!derive(8, 4, 0xbb).unwrap().matches(&job));
    assert!(!derive(8, 3, 0xba).unwrap().matches(&job));
    for at in [0, 1, 9, 41, 73, 105, 113, 117, 148] {
        job.response_bytes[at] ^= 1;
        assert!(!w.matches(&job));
        job.response_bytes[at] ^= 1;
    }
    job.region_indices.as_mut().unwrap().swap(0, 1);
    assert!(!w.matches(&job));
}
