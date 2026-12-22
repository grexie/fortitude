//! Standalone, bounded chain-4099 V6 payment history. The only external inputs
//! are the authenticated genesis digest, reviewed guest ID and wanted height.
//! No snapshot, previous tip, private note openings or validator keys are read.
use super::*;
#[cfg(feature = "auth")]
pub mod authenticated;
#[cfg(feature = "auth")]
pub mod batch;
pub mod direct;
use fort_crypto::{sha3_256, SigAlg};
use fort_node::{
    types::{MAX_TX_GAS, SHIELDED_TRANSFER_FLAT_GAS},
    LocalFeeMarket, ProtocolSchedule,
};
use fort_state::{
    ChainMeta, FullStateSnapshot, MemoryStateProvider, StateProvider, StateWriteBatch,
};
use fort_vm::FortVm;

const START: &[u8; 8] = b"FORTIG01";
const BOOT_LIMIT: usize = 156 + 1300 * MAX_ROWS;
// Charge a full archive frontier, index entry and all three reader arguments.
// The roster, range labels, seed notes and certificates are already in the file.
pub const EXTRA: usize = 2360 + 80 + 32 + 32 + 8;
fn fits(bytes: usize, n: usize) -> bool {
    (1..=MAX_ROWS).contains(&n)
        && bytes
            .checked_add(EXTRA)
            .is_some_and(|total| total < 5000 * n)
}
#[test]
fn strict_budget() {
    let cutoff = 5000 * MAX_ROWS - EXTRA;
    assert!(fits(cutoff - 1, MAX_ROWS));
    assert!(!fits(cutoff, MAX_ROWS));
    assert!(!fits(0, 0));
    assert!(!fits(0, MAX_ROWS + 1));
    assert!(!fits(usize::MAX, 1));
}
pub const LIMIT: usize = 8 + 12 + BOOT_LIMIT + PIN_LIMIT + MAX_META + MAX_SEGMENT;
type Seed = Vec<(Hash, EncryptedNote)>;

fn bootstrap(roster: &[Address; 3], notes: &Seed) -> Result<Vec<u8>> {
    ensure!((1..=MAX_ROWS).contains(&notes.len()));
    let mut b = LAB.to_le_bytes().to_vec();
    b.extend(default_genesis_hash(LAB));
    b.extend(1u64.to_le_bytes()); // unconditional V6 activation height
    for addr in roster {
        b.extend(addr.as_bytes());
    }
    b.extend((notes.len() as u32).to_le_bytes());
    for (cm, n) in notes {
        ensure!(n.kem_ciphertext.len() == 1088 && n.ciphertext.len() == 144);
        b.extend(cm);
        b.extend(&n.kem_ciphertext);
        b.extend(n.ephemeral_tag);
        b.extend(&n.ciphertext);
        b.extend(n.mac);
    }
    Ok(b)
}
fn digest(b: &[u8]) -> Hash {
    let mut x = b"fort:archive:funded-genesis:v1:".to_vec();
    x.extend(b);
    sha3_256(&x)
}
fn open_boot(mut b: &[u8], roster: &[Address; 3]) -> Result<Seed> {
    ensure!(
        take::<8>(&mut b)? == LAB.to_le_bytes() && take::<32>(&mut b)? == default_genesis_hash(LAB)
    );
    ensure!(u64::from_le_bytes(take(&mut b)?) == 1);
    for addr in roster {
        ensure!(take::<32>(&mut b)? == *addr.as_bytes());
    }
    let n = u32::from_le_bytes(take(&mut b)?) as usize;
    ensure!((1..=MAX_ROWS).contains(&n) && b.len() == 1300 * n);
    let mut notes = Vec::with_capacity(n);
    for _ in 0..n {
        notes.push((
            take(&mut b)?,
            EncryptedNote {
                kem_ciphertext: take::<1088>(&mut b)?.to_vec(),
                ephemeral_tag: take(&mut b)?,
                ciphertext: take::<144>(&mut b)?.to_vec(),
                mac: take(&mut b)?,
            },
        ));
    }
    ensure!(b.is_empty());
    Ok(notes)
}
fn field<'a>(data: &mut &'a [u8], max: usize) -> Result<&'a [u8]> {
    let n = u32::from_le_bytes(take(data)?) as usize;
    ensure!(n > 0 && n <= max && n <= data.len());
    let (v, rest) = data.split_at(n);
    *data = rest;
    Ok(v)
}
struct Decoded<'a> {
    notes: Seed,
    trust: Trust,
    earlier: Vec<FinalityCertificate>,
    history: CheckedHistory,
    journal: Hash,
    seal: &'a [u8],
}
fn decode_bundle<'a>(pin: Hash, height: u64, bytes: &'a [u8]) -> Result<Decoded<'a>> {
    ensure!(bytes.len() <= LIMIT && (1..=MAX_BLOCKS as u64).contains(&height));
    let mut src = bytes
        .strip_prefix(START)
        .context("expected a complete genesis bundle")?;
    let boot = field(&mut src, BOOT_LIMIT)?;
    ensure!(digest(boot) == pin, "genesis pin mismatch");
    let labels = field(&mut src, PIN_LIMIT)?;
    let trust: Trust = serde_json::from_slice(labels)?;
    // Treat these as untrusted labels. The bootstrap binds the roster. Every
    // other value must be reproduced from signed blocks and independent replay.
    ensure!(
        serde_json::to_vec(&trust)? == labels
            && trust.prior_height == 0
            && trust.prior_timestamp_ms == 0
            && trust.end_height == height
    );
    trust.count()?;
    let notes = open_boot(boot, &trust.roster)?;
    let zipped = field(&mut src, MAX_META)?;
    let raw = decompress(zipped, MAX_META)?;
    let earlier: Vec<FinalityCertificate> = serde_json::from_slice(&raw)?;
    ensure!(
        earlier.len() + 1 == height as usize
            && raw == serde_json::to_vec(&earlier)?
            && zipped == compress(&raw)?
    );
    let (history, journal, seal) = inspect(&trust, src)?;
    Ok(Decoded {
        notes,
        trust,
        earlier,
        history,
        journal,
        seal,
    })
}

// Private deterministic transition shared by the original-proof preflight
// and the sealed reader. Never a substitute for either proof check.
fn transition(d: &Decoded<'_>) -> Result<FullStateSnapshot> {
    let db = MemoryStateProvider::new();
    let mut commitments = HashSet::new();
    ensure!(d.notes.iter().all(|(cm, _)| commitments.insert(*cm)));
    db.commit_batch(StateWriteBatch {
        new_notes: d.notes.clone(),
        ..Default::default()
    })?;
    let schedule = ProtocolSchedule::v5_to_v6_at(1, false);
    let mut market = LocalFeeMarket::default();
    let vm = FortVm::with_defaults()?.for_protocol(6);
    let fuel = SHIELDED_TRANSFER_FLAT_GAS
        .checked_add(vm.pq_fuel().shielded_proof_verify)
        .context("fuel")?;
    for (block, cert) in d
        .history
        .blocks
        .iter()
        .zip(d.earlier.iter().chain([&d.history.finality]))
    {
        let h = &block.header;
        let rules = schedule.params_for_height(h.height);
        ensure!(rules.protocol_version == 6 && rules.shielded_only && rules.shielded_proposer_tips);
        ensure!(h.upgrade_signal.is_none() && h.proposer_sig_alg == SigAlg::MlDsa65);
        ensure!(cert.height == h.height && cert.block_hash == h.block_hash());
        ensure!((2..=3).contains(&cert.attestations.len()));
        ensure!(
            cert.attestations
                .iter()
                .map(|a| a.validator)
                .collect::<HashSet<_>>()
                .len()
                == cert.attestations.len()
        );
        ensure!(cert
            .attestations
            .iter()
            .all(|a| a.timestamp_ms == h.timestamp_ms
                && a.protocol_version == 6
                && a.sig_alg == SigAlg::MlDsa65));
        ensure!(cert.verify(LAB, default_genesis_hash(LAB), Some(&d.trust.roster), 2));
        market.set_min_base_fee(rules.min_base_fee);
        let burn = market
            .base_fee_for(None)
            .checked_mul(fuel as u128)
            .context("base fee")?;
        let mut batch = StateWriteBatch::default();
        let (mut used, mut burned, mut tips) = (0u64, 0u128, 0u128);
        ensure!(block.payments.len() == block.receipts.len());
        for (i, (body, r)) in block.payments.iter().zip(&block.receipts).enumerate() {
            let s = validate_record(body)?;
            ensure!((fuel..=rules.max_tx_gas.min(MAX_TX_GAS)).contains(&body.gas_limit));
            used = used.checked_add(body.gas_limit).context("gas")?;
            ensure!(used <= rules.max_block_gas && db.is_known_note_root(&s.anchor_root)?);
            let tip = s.fee.checked_sub(burn).context("underfunded payment")?;
            ensure!(
                *r == TxReceipt {
                    tx_hash: body.tx_hash(),
                    block_height: h.height,
                    tx_index: i as u32,
                    success: true,
                    status: "Success".into(),
                    fuel_consumed: fuel,
                    gas_paid: s.fee,
                    base_fee_burned: burn,
                    priority_tip: tip,
                    deployed_contract: None,
                    events: vec![],
                    output: vec![],
                },
                "receipt mismatch"
            );
            burned = burned.checked_add(burn).context("burn overflow")?;
            tips = tips.checked_add(tip).context("tip overflow")?;
            for nf in &s.nullifiers {
                // inspect also enforces uniqueness within the whole segment.
                ensure!(!db.has_nullifier(nf)?);
                batch.nullifiers.push(*nf);
            }
            for (cm, n) in s.output_commitments.iter().zip(&s.encrypted_notes) {
                ensure!(commitments.insert(*cm));
                batch.new_notes.push((*cm, n.clone()));
            }
        }
        if let Some(tip) = &block.tip {
            ensure!(tips > 0 && tip.verify_value(tips) && commitments.insert(tip.commitment));
            batch
                .new_notes
                .push((tip.commitment, tip.encrypted_note.clone()));
        } else {
            burned = burned.checked_add(tips).context("tip burn overflow")?;
            tips = 0;
        }
        ensure!(burned == h.base_fee_burned && tips == h.priority_tips);
        market.update_after_block(&Default::default());
        batch.meta = Some(ChainMeta {
            height: h.height,
            last_block_hash: h.block_hash(),
            last_timestamp_ms: Some(h.timestamp_ms),
            active_protocol_version: 6,
            min_base_fee: market.min_base_fee,
            hotspot_base_fees: market.hotspot_base_fees(),
            ..Default::default()
        });
        let roots = db.commit_batch(batch)?;
        ensure!(
            roots == cert.roots
                && roots.state_root == h.state_root
                && roots.accounts_root == h.accounts_root
                && roots.note_root == h.note_root
                && roots.nullifier_root == h.nullifier_root,
            "root mismatch"
        );
        ensure!(
            db.export_snapshot()?.compute_manifest_hash(&roots) == cert.manifest_hash,
            "manifest mismatch"
        );
    }
    Ok(db.export_snapshot()?)
}

/// Disjoint serialized byte charges. Compression is joint for block metadata
/// and the terminal certificate, so attributing separate compressed lengths
/// to their components would misstate the actual artifact size.
#[derive(serde::Serialize, Debug)]
pub struct Charges {
    pub genesis_header: usize,
    pub funded_notes: usize,
    pub framing: usize,
    pub labels: usize,
    pub earlier_certificates: usize,
    pub block_metadata_with_terminal_certificate: usize,
    pub payment_fields: usize,
    pub encrypted_outputs: usize,
    pub witness_digests: usize,
    pub index_and_pins: usize,
}
impl Charges {
    pub fn total(&self) -> usize {
        self.genesis_header
            + self.funded_notes
            + self.framing
            + self.labels
            + self.earlier_certificates
            + self.block_metadata_with_terminal_certificate
            + self.payment_fields
            + self.encrypted_outputs
            + self.witness_digests
            + self.index_and_pins
    }
}

/// Measurement only. Contains no reusable authorization or mutable entry point.
pub struct Candidate {
    charges: Charges,
    bytes: Vec<u8>,
    pin: Hash,
    height: u64,
    count: usize,
}
impl Candidate {
    pub fn charges(&self) -> &Charges {
        &self.charges
    }
    pub fn pin(&self) -> Hash {
        self.pin
    }
    pub fn charged_before_receipt(&self) -> usize {
        self.bytes.len() + EXTRA
    }
    pub fn allowance(&self) -> usize {
        (5000 * self.count).saturating_sub(self.charged_before_receipt() + 1)
    }
    /// Even a deliberately over-budget calibration must pass the full cryptographic
    /// verifier and cold reconstruction. No state is returned by calibration.
    pub fn calibrate(&self, id: Digest, seal: &[u8]) -> Result<Vec<u8>> {
        ensure!((1..=MAX_SEAL).contains(&seal.len()));
        let mut bytes = self.bytes.clone();
        bytes.extend(seal);
        check_calibration(self.pin, id, self.height, &bytes)?;
        Ok(bytes)
    }
    pub fn finish(&self, id: Digest, receipt: &Receipt) -> Result<Vec<u8>> {
        let seal = wire().serialize(receipt)?;
        ensure!(
            seal.len() <= self.allowance(),
            "complete history exceeds storage budget"
        );
        let mut bytes = self.bytes.clone();
        bytes.extend(seal);
        replay(self.pin, id, self.height, &bytes)?;
        Ok(bytes)
    }
}
/// Requires the host's checked originals. Only the public funded notes enter the bootstrap.
pub fn candidate(
    p: &Prepared,
    trust: &Trust,
    notes: &Seed,
    earlier: &[FinalityCertificate],
) -> Result<Candidate> {
    ensure!(earlier.len() < MAX_BLOCKS);
    let boot = bootstrap(&trust.roster, notes)?;
    let pin = digest(&boot);
    let mut bytes = START.to_vec();
    let raw = serde_json::to_vec(earlier)?;
    ensure!(raw.len() <= MAX_META);
    let labels = serde_json::to_vec(trust)?;
    let prior = compress(&raw)?;
    // The same sizes are enforced by bootstrap decoding and inspect().
    // Each payment includes two 1,268-byte encrypted outputs. Their
    // commitments are part of the public payment fields.
    let funded_notes = notes.len() * 1300;
    let frame_header = MAGIC.len() + 2 * 4;
    let metadata = u32::from_le_bytes(
        p.history
            .get(frame_header - 4..frame_header)
            .context("truncated history")?
            .try_into()?,
    ) as usize;
    let charges = Charges {
        genesis_header: boot
            .len()
            .checked_sub(funded_notes)
            .context("bootstrap length")?,
        funded_notes,
        framing: START.len() + 3 * 4 + frame_header,
        labels: labels.len(),
        earlier_certificates: prior.len(),
        block_metadata_with_terminal_certificate: metadata,
        payment_fields: (BODY - 2 * 1268) * p.count,
        encrypted_outputs: 2 * 1268 * p.count,
        witness_digests: 32 * p.count,
        index_and_pins: EXTRA,
    };
    for part in [boot, labels, prior] {
        bytes.extend(u32::try_from(part.len())?.to_le_bytes());
        bytes.extend(part);
    }
    bytes.extend(&p.history);
    ensure!(
        charges.total() == bytes.len() + EXTRA,
        "archive accounting mismatch"
    );
    let height = trust.end_height;
    let d = decode_bundle(pin, height, &bytes)?;
    ensure!(d.journal == p.journal && d.seal.is_empty());
    transition(&d)?;
    Ok(Candidate {
        charges,
        bytes,
        pin,
        height,
        count: p.count,
    })
}
impl Candidate {
    pub fn wallet_root(&self, id: Digest) -> Result<Digest> {
        let d = decode_bundle(self.pin, self.height, &self.bytes)?;
        tree::measure_root(id, &d.history)
    }

    #[cfg(feature = "prove")]
    pub fn aggregate_wallets(
        &self,
        id: Digest,
        vm: &std::path::Path,
        load: impl FnMut(usize) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let d = decode_bundle(self.pin, self.height, &self.bytes)?;
        let journals = tree::from_history(&d.history)?;
        let seal = tree::prove(vm, id, &journals, load)?;
        self.attach_union(id, &seal)
    }

    pub fn attach_union(&self, id: Digest, seal: &[u8]) -> Result<Vec<u8>> {
        ensure!((1..=MAX_SEAL).contains(&seal.len()));
        let mut bytes = self.bytes.clone();
        bytes.extend(seal);
        check_tree_calibration(self.pin, id, self.height, &bytes)?;
        Ok(bytes)
    }
}

// The reader chooses the protocol. No fallback from a failed proof to
// another verifier, signatures, original proofs or local state.
fn verified_tree(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<Rebuilt> {
    let d = decode_bundle(pin, height, bytes)?;
    let journals = tree::from_history(&d.history)?;
    tree::verify(id, &journals, d.seal)?;
    let state = transition(&d)?;
    Ok(Rebuilt {
        state,
        history: d.history,
    })
}

pub fn check_tree_calibration(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<()> {
    verified_tree(pin, id, height, bytes).map(|_| ())
}

pub fn replay_tree(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<Rebuilt> {
    ensure!(bytes.len() <= MAX_SEGMENT);
    let rebuilt = verified_tree(pin, id, height, bytes)?;
    let n = rebuilt
        .history
        .blocks
        .iter()
        .map(|b| b.payments.len())
        .sum();
    ensure!(
        fits(bytes.len(), n),
        "complete recursive history exceeds storage budget"
    );
    Ok(rebuilt)
}

pub struct Rebuilt {
    pub state: FullStateSnapshot,
    pub history: CheckedHistory,
}
fn verified(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<Rebuilt> {
    let d = decode_bundle(pin, height, bytes)?;
    ensure!(
        (1..=MAX_SEAL).contains(&d.seal.len()),
        "aggregate receipt required"
    );
    let receipt: Receipt = wire().deserialize(d.seal)?;
    ensure!(wire().serialize(&receipt)? == d.seal);
    check_seal(id, d.journal, &receipt)?;
    let state = transition(&d)?;
    Ok(Rebuilt {
        state,
        history: d.history,
    })
}
/// This can report a genuine proof over a tiny, over-budget fixture but
/// cannot release reconstructed state or qualify it for the storage target.
pub fn check_calibration(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<()> {
    verified(pin, id, height, bytes).map(|_| ())
}
/// Cold, budget-enforcing reader. No originals, external tip commitment,
/// checkpoint or trusted intermediate state can be supplied here.
pub fn replay(pin: Hash, id: Digest, height: u64, bytes: &[u8]) -> Result<Rebuilt> {
    ensure!(bytes.len() <= MAX_SEGMENT);
    let out = verified(pin, id, height, bytes)?;
    let n: usize = out.history.blocks.iter().map(|b| b.payments.len()).sum();
    ensure!(
        fits(bytes.len(), n),
        "complete history exceeds storage budget"
    );
    Ok(out)
}

#[cfg(test)]
pub(super) fn check_fixture(c: &Candidate, source: &FullStateSnapshot) -> Result<()> {
    let read = || decode_bundle(c.pin, c.height, &c.bytes);
    let mut d = read()?;
    let out = transition(&d)?;
    ensure!(
        out.notes == source.notes
            && out.known_note_roots == source.known_note_roots
            && out.nullifiers == source.nullifiers
            && out.meta.commitment() == source.meta.commitment()
    );
    ensure!(check_calibration(c.pin, Digest::ZERO, c.height, &c.bytes).is_err());
    let mut bad = c.pin;
    bad[0] ^= 1;
    ensure!(decode_bundle(bad, c.height, &c.bytes).is_err());
    ensure!(decode_bundle(c.pin, c.height + 1, &c.bytes).is_err());
    ensure!(decode_bundle(c.pin, c.height, &c.bytes[..c.bytes.len() - 1]).is_err());
    let mut tampered = c.bytes.clone();
    tampered[12] ^= 1;
    ensure!(decode_bundle(c.pin, c.height, &tampered).is_err());
    // Exercise the deterministic state checks separately from the signature gate.
    d.history.blocks[0].receipts[0].fuel_consumed += 1;
    ensure!(transition(&d).is_err());
    let mut d = read()?;
    d.notes[0].1.ciphertext[0] ^= 1;
    ensure!(transition(&d).is_err());
    let mut d = read()?;
    let TxKind::Shielded(ref mut payment) = d.history.blocks[0].payments[0].kind else {
        unreachable!()
    };
    payment.anchor_root[0] ^= 1;
    ensure!(transition(&d).is_err());
    let mut d = read()?;
    d.history.blocks[0].payments[0].gas_limit = 1;
    ensure!(transition(&d).is_err());
    Ok(())
}

#[cfg(feature = "native")]
pub mod native;
