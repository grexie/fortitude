//! Production `FTSEAL03` 11-layer Stacked DRG (`D=6`) + 4-round Feistel Expander (`D=8`)
//! KoalaBear Poseidon2 PoRep alignment for `tools/fort-sdr` (`STORAGE-001`).
//!
//! Bridges `FIP-106` sector contexts (`281` bytes) with `fort_zk::koala::storage_seal`'s
//! upgraded `KoalaSdrSealAir` (`FTSEAL03`) verifier, enforcing:
//! - 11 sequential layers (`KOALA_SDR_LAYERS = 11`)
//! - 6 DRG parents (`KOALA_SDR_DRG_PARENTS = 6`) via deterministic `expected_koala_sdr_drg_parents`
//! - 8 bijective 4-round Feistel Expander parents (`KOALA_SDR_EXP_PARENTS = 8`)
//! - Strict `>= KOALA_SDR_MIN_ADMISSION_SAMPLES (176)` distinct sample admission batches
//! - Canonical RC (`kind == 0`) vs AC (`kind == 1`) `comm_d` validation (`STORAGE-007` / `ZK-004`).

use anyhow::{anyhow, ensure, Result};
use fort_zk::koala::hash::{bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_digest_to_bytes32, p2_merkle};
pub use fort_zk::koala::storage_seal::{
    derive_koala_sdr_challenge_indices, expected_koala_sdr_drg_parents,
    expected_koala_sdr_expander_parents, koala_sdr_seal_verifier_id, prove_koala_sdr_seal,
    seal_koala_sdr_sector, verify_koala_sdr_seal, verify_koala_sdr_seal_batch,
    verify_koala_sdr_seal_openings, KoalaSdrBatchProof, KoalaSdrPublicInputs,
    KoalaSdrSampleOpening, SealedKoalaSdrSector, KOALA_SDR_DRG_PARENTS, KOALA_SDR_EXP_PARENTS,
    KOALA_SDR_GRAPH_SEED, KOALA_SDR_LAYERS, KOALA_SDR_MIN_ADMISSION_SAMPLES,
    KOALA_SDR_PROOF_MAGIC, KOALA_SDR_SAMPLES_PER_PROOF,
};
use sha3::{Digest, Sha3_256};

use crate::{hash, profile, Node};

/// Computes the canonical KoalaBear Poseidon2 binary Merkle root of `2^depth` all-zero
/// 32-byte data leaves (used as the RC `kind == 0` `comm_d` commitment in `FTSEAL03`).
pub fn koala_reserved_comm_d(depth: usize) -> Result<Node> {
    ensure!(depth >= 2 && depth <= 30, "invalid Koala SDR depth {depth}");
    let mut node = bytes32_to_koala_strict(&[0u8; 32]).map_err(|e| anyhow!(e))?;
    for _ in 0..depth {
        node = p2_merkle(node, node);
    }
    Ok(koala_digest_to_bytes32(&node))
}

/// Validates `comm_d` and `assignment_id` rules for a KoalaBear `FTSEAL03` sector (`STORAGE-007`).
pub fn validate_koala_sector_comm_d(
    kind: u8,
    assignment_id: &Node,
    comm_d: &Node,
    depth: usize,
    expected_assignment_comm_d: Option<&Node>,
) -> Result<()> {
    let reserved = koala_reserved_comm_d(depth)?;
    match kind {
        0 => {
            ensure!(
                *comm_d == reserved,
                "RC sector (kind=0) comm_d must equal koala_reserved_comm_d({depth})"
            );
            ensure!(
                *assignment_id == [0u8; 32],
                "RC sector (kind=0) must have all-zero assignment_id"
            );
            Ok(())
        }
        1 => {
            ensure!(
                *assignment_id != [0u8; 32],
                "AC sector (kind=1) must specify a non-zero assignment_id"
            );
            ensure!(
                *comm_d != reserved,
                "AC sector (kind=1) comm_d cannot equal koala_reserved_comm_d({depth})"
            );
            let expected = expected_assignment_comm_d
                .ok_or_else(|| anyhow!("AC sector (kind=1) requires expected_assignment_comm_d"))?;
            ensure!(
                *comm_d == *expected,
                "AC sector (kind=1) comm_d does not match authorized assignment expected_comm_d"
            );
            Ok(())
        }
        other => anyhow::bail!("invalid FIP-106 sector kind {other} (expected 0=RC or 1=AC)"),
    }
}

/// Deterministically draws `count` pairwise-distinct non-zero challenge indices in `1..(1 << depth)`
/// for `FTSEAL03` using `SHAKE256("fort:porep:indices:v2:" || stage_seed)` (matching `FIP-106` §3.2
/// and `fort_zk::koala::storage_seal::derive_koala_sdr_challenge_indices`).
pub fn draw_koala_sdr_indices(stage_seed: &Node, depth: usize, count: usize) -> Result<Vec<u32>> {
    derive_koala_sdr_challenge_indices(stage_seed, depth, count).map_err(|e| anyhow!(e))
}

/// Builds and proves one 4-sample `FTSEAL03` chunk for a sealed KoalaBear SDR sector.
#[allow(clippy::too_many_arguments)]
pub fn prove_koala_sdr_chunk(
    sector: &SealedKoalaSdrSector,
    stage: u8,
    ticket: Node,
    beacon: Node,
    precommit_height: u64,
    challenge_height: u64,
    indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF],
    zk_seed: [u8; 32],
) -> Result<(KoalaSdrPublicInputs, Vec<u8>)> {
    let pc_id = hash(b"precommit", &[&ticket, &sector.comm_c, &sector.comm_r]);
    let stage_seed = hash(
        if stage == 0 { b"screen" } else { b"challenge" },
        &[
            &pc_id,
            &precommit_height.to_le_bytes(),
            &challenge_height.to_le_bytes(),
            &beacon,
        ],
    );
    let openings: [KoalaSdrSampleOpening; KOALA_SDR_SAMPLES_PER_PROOF] = std::array::from_fn(|s| {
        sector
            .opening_for(indices[s])
            .expect("valid non-zero index within sector bounds")
    });
    let pub_in = KoalaSdrPublicInputs {
        stage,
        profile: profile(),
        pc_id,
        ticket,
        replica_id: sector.replica_id,
        comm_d: sector.comm_d,
        comm_c: sector.comm_c,
        comm_r: sector.comm_r,
        stage_seed,
        beacon,
        precommit_height,
        challenge_height,
        indices,
        openings,
    };
    let proof = prove_koala_sdr_seal(&pub_in, zk_seed).map_err(|e| anyhow!(e))?;
    Ok((pub_in, proof))
}

/// Runs an end-to-end 11-layer Stacked DRG (`D=6`) + Feistel Expander (`D=8`) `FTSEAL03`
/// seal -> prove -> verify trial at the given `depth` (default 6 -> 64 nodes for quick CLI rehearsal).
pub fn run_koala_sdr_trial(depth: usize) -> Result<()> {
    ensure!(
        (4..=12).contains(&depth),
        "koala-sdr-trial depth must be in 4..=12 (got {depth})"
    );
    let n = 1usize << depth;
    let replica_id: Node = sha3::Digest::finalize(
        Sha3_256::new()
            .chain_update(b"fort:koala-sdr-trial:replica:")
            .chain_update((depth as u64).to_le_bytes()),
    )
    .into();
    let data_leaves: Vec<Node> = (0..n)
        .map(|i| {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw))
        })
        .collect();
    let sector = seal_koala_sdr_sector(replica_id, data_leaves).map_err(|e| anyhow!(e))?;
    validate_koala_sector_comm_d(1, &[0xAB; 32], &sector.comm_d, depth, Some(&sector.comm_d))?;

    let ticket = hash(b"ticket", &[&replica_id]);
    let beacon = hash(b"beacon", &[&replica_id]);
    let pc_id = hash(b"precommit", &[&ticket, &sector.comm_c, &sector.comm_r]);
    let stage_seed = hash(
        b"challenge",
        &[&pc_id, &100u64.to_le_bytes(), &110u64.to_le_bytes(), &beacon],
    );
    let drawn = draw_koala_sdr_indices(&stage_seed, depth, KOALA_SDR_SAMPLES_PER_PROOF)?;
    let indices: [u32; KOALA_SDR_SAMPLES_PER_PROOF] = drawn.try_into().unwrap();
    let (pub_in, proof) = prove_koala_sdr_chunk(
        &sector,
        1,
        ticket,
        beacon,
        100,
        110,
        indices,
        [0x77; 32],
    )?;
    verify_koala_sdr_seal(&proof, &pub_in).map_err(|e| anyhow!(e))?;
    eprintln!(
        "koala-sdr FTSEAL03 verified: layers={} drg_d={} exp_d={} depth={} comm_d={} comm_c={} comm_r={} proof_bytes={} min_admission_samples={}",
        KOALA_SDR_LAYERS,
        KOALA_SDR_DRG_PARENTS,
        KOALA_SDR_EXP_PARENTS,
        depth,
        hex::encode(sector.comm_d),
        hex::encode(sector.comm_c),
        hex::encode(sector.comm_r),
        proof.len(),
        KOALA_SDR_MIN_ADMISSION_SAMPLES
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage001_fort_sdr_aligns_with_11layer_drg_expander_ftseal03() -> Result<()> {
        let depth = 6usize;
        let n = 1usize << depth;
        let replica_id = [0x33u8; 32];
        let data_leaves: Vec<Node> = (0..n)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&(i as u32).to_le_bytes());
                koala_digest_to_bytes32(&bytes32_to_koala_hashed(&raw))
            })
            .collect();
        let sector = seal_koala_sdr_sector(replica_id, data_leaves).map_err(|e| anyhow!(e))?;
        let ticket = hash(b"ticket", &[&replica_id]);
        let beacon = [0x55u8; 32];
        let indices = [3u32, 17, 39, 60];
        let (pub_in, proof) = prove_koala_sdr_chunk(
            &sector,
            1,
            ticket,
            beacon,
            10,
            20,
            indices,
            [0x91; 32],
        )?;
        assert!(proof.starts_with(KOALA_SDR_PROOF_MAGIC));
        verify_koala_sdr_seal(&proof, &pub_in).map_err(|e| anyhow!(e))?;

        // Collapsed 1D-chain and star-graph parents MUST fail verification.
        let mut chain_1d = pub_in.clone();
        chain_1d.openings[0].drg_parent_indices = [2; KOALA_SDR_DRG_PARENTS];
        assert!(verify_koala_sdr_seal_openings(&chain_1d).is_err());

        let mut star = pub_in.clone();
        star.openings[1].drg_parent_indices = [0; KOALA_SDR_DRG_PARENTS];
        assert!(verify_koala_sdr_seal_openings(&star).is_err());

        let stage_seed = pub_in.stage_seed;
        // Under-sampled batch (< 176 distinct samples) MUST fail closed.
        let tiny_batch = KoalaSdrBatchProof {
            chunks: vec![(pub_in, proof)],
        };
        assert!(verify_koala_sdr_seal_batch(&tiny_batch, KOALA_SDR_MIN_ADMISSION_SAMPLES).is_err());

        let drawn = draw_koala_sdr_indices(&stage_seed, depth, KOALA_SDR_SAMPLES_PER_PROOF)?;
        let expected_drawn = derive_koala_sdr_challenge_indices(
            &stage_seed,
            depth,
            KOALA_SDR_SAMPLES_PER_PROOF,
        )
        .map_err(|e| anyhow!(e))?;
        assert_eq!(drawn, expected_drawn);

        // RC vs AC comm_d enforcement.
        let rc_comm_d = koala_reserved_comm_d(depth)?;
        validate_koala_sector_comm_d(0, &[0u8; 32], &rc_comm_d, depth, None)?;
        assert!(validate_koala_sector_comm_d(0, &[0u8; 32], &sector.comm_d, depth, None).is_err());
        assert!(validate_koala_sector_comm_d(1, &[1u8; 32], &rc_comm_d, depth, Some(&rc_comm_d)).is_err());
        validate_koala_sector_comm_d(1, &[1u8; 32], &sector.comm_d, depth, Some(&sector.comm_d))?;
        Ok(())
    }
}
