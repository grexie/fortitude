//! Post-Quantum Validator P2P Handshake (`ML-KEM-768` + `ML-DSA-65`).
//!
//! Used by Phase 2 BFT validator peers to establish quantum-resistant encrypted
//! and mutually authenticated transport session keys bound to `(chain_id, genesis_hash, nonces)` (`[L-02]`).

use anyhow::{bail, Result};
use fort_crypto::{random_bytes, sha3_256, verify_signature, Address, KemKeypair, PqKeypair, SigAlg};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pHello {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub client_nonce: [u8; 32],
    pub node_sig_alg: SigAlg,
    pub node_pubkey: Vec<u8>,
    pub kem_encapsulation_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pAccept {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub client_nonce: [u8; 32],
    pub server_nonce: [u8; 32],
    pub peer_sig_alg: SigAlg,
    pub peer_pubkey: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pSessionKey {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
}

fn sig_alg_tag(alg: SigAlg) -> u8 {
    match alg {
        SigAlg::MlDsa65 => 1,
        SigAlg::MlDsa87 => 2,
        SigAlg::SlhDsaShake128f => 3,
    }
}

fn hello_transcript(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    node_sig_alg: SigAlg,
    node_pubkey: &[u8],
    kem_ek: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(112 + node_pubkey.len() + kem_ek.len());
    buf.extend_from_slice(b"fort:p2p:hello:v3:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(client_nonce);
    buf.push(sig_alg_tag(node_sig_alg));
    buf.extend_from_slice(&(node_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(node_pubkey);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    sha3_256(&buf)
}

#[allow(clippy::too_many_arguments)]
fn accept_transcript(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    node_sig_alg: SigAlg,
    node_pubkey: &[u8],
    peer_sig_alg: SigAlg,
    peer_pubkey: &[u8],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        160 + node_pubkey.len() + peer_pubkey.len() + kem_ek.len() + kem_ct.len(),
    );
    buf.extend_from_slice(b"fort:p2p:accept:v3:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_nonce);
    buf.push(sig_alg_tag(node_sig_alg));
    buf.extend_from_slice(&(node_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(node_pubkey);
    buf.push(sig_alg_tag(peer_sig_alg));
    buf.extend_from_slice(&(peer_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(peer_pubkey);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ct);
    sha3_256(&buf)
}

fn derive_session(
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_initiator: bool,
) -> P2pSessionKey {
    let mut k1 = Vec::with_capacity(80);
    k1.extend_from_slice(b"fort:p2p:i2r:v2:");
    k1.extend_from_slice(shared_secret);
    k1.extend_from_slice(transcript_hash);
    let i2r = sha3_256(&k1);

    let mut k2 = Vec::with_capacity(80);
    k2.extend_from_slice(b"fort:p2p:r2i:v2:");
    k2.extend_from_slice(shared_secret);
    k2.extend_from_slice(transcript_hash);
    let r2i = sha3_256(&k2);

    if is_initiator {
        P2pSessionKey {
            tx_key: i2r,
            rx_key: r2i,
        }
    } else {
        P2pSessionKey {
            tx_key: r2i,
            rx_key: i2r,
        }
    }
}

/// Initiator creates an authenticated `P2pHello` advertising a fresh ML-KEM-768 key
/// bound to `(chain_id, genesis_hash, client_nonce)`.
pub fn initiate_p2p_handshake(
    identity: &PqKeypair,
    chain_id: u64,
    genesis_hash: [u8; 32],
) -> Result<(P2pHello, KemKeypair)> {
    let kem = KemKeypair::generate()?;
    let client_nonce = random_bytes::<32>()?;
    let transcript = hello_transcript(
        chain_id,
        &genesis_hash,
        &client_nonce,
        identity.alg,
        &identity.pubkey,
        &kem.encapsulation_key,
    );
    let signature = identity.sign(&transcript)?;
    Ok((
        P2pHello {
            chain_id,
            genesis_hash,
            client_nonce,
            node_sig_alg: identity.alg,
            node_pubkey: identity.pubkey.clone(),
            kem_encapsulation_key: kem.encapsulation_key.clone(),
            signature,
        },
        kem,
    ))
}

/// Responder verifies chain domain, optional peer allowlist (`[NODE-M05]`), and initiator's
/// ML-DSA signature, encapsulates an ML-KEM-768 shared secret, signs the full transcript
/// binding both peer identities, and returns `(P2pAccept, P2pSessionKey)`.
pub fn respond_p2p_handshake(
    identity: &PqKeypair,
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    hello: &P2pHello,
    allowed_peers: Option<&[Address]>,
) -> Result<(P2pAccept, P2pSessionKey)> {
    if hello.chain_id != expected_chain_id || hello.genesis_hash != expected_genesis_hash {
        bail!("peer P2pHello chain_id / genesis_hash mismatch");
    }
    if let Some(allowlist) = allowed_peers {
        let peer_addr = Address::from_pubkey(&hello.node_pubkey);
        if !allowlist.contains(&peer_addr) {
            bail!(
                "peer {} is not in allowed_peers roster",
                peer_addr.to_bech32m()
            );
        }
    }
    let h_tx = hello_transcript(
        hello.chain_id,
        &hello.genesis_hash,
        &hello.client_nonce,
        hello.node_sig_alg,
        &hello.node_pubkey,
        &hello.kem_encapsulation_key,
    );
    if !verify_signature(
        hello.node_sig_alg,
        &hello.node_pubkey,
        &h_tx,
        &hello.signature,
    ) {
        bail!("peer P2pHello ML-DSA signature verification failed");
    }
    let server_nonce = random_bytes::<32>()?;
    let (kem_ciphertext, shared_secret) = KemKeypair::encapsulate(&hello.kem_encapsulation_key)?;
    let a_tx = accept_transcript(
        hello.chain_id,
        &hello.genesis_hash,
        &hello.client_nonce,
        &server_nonce,
        hello.node_sig_alg,
        &hello.node_pubkey,
        identity.alg,
        &identity.pubkey,
        &hello.kem_encapsulation_key,
        &kem_ciphertext,
    );
    let signature = identity.sign(&a_tx)?;
    let session = derive_session(&shared_secret, &a_tx, false);
    Ok((
        P2pAccept {
            chain_id: hello.chain_id,
            genesis_hash: hello.genesis_hash,
            client_nonce: hello.client_nonce,
            server_nonce,
            peer_sig_alg: identity.alg,
            peer_pubkey: identity.pubkey.clone(),
            kem_ciphertext,
            signature,
        },
        session,
    ))
}

/// Initiator verifies responder's chain domain, echoed `client_nonce`, optional peer allowlist
/// (`[NODE-M05]`), and ML-DSA signature over the full identity-bound transcript, then decapsulates
/// the ML-KEM-768 ciphertext.
pub fn finalize_p2p_handshake(
    hello: &P2pHello,
    kem: &KemKeypair,
    accept: &P2pAccept,
    allowed_peers: Option<&[Address]>,
) -> Result<P2pSessionKey> {
    if accept.chain_id != hello.chain_id
        || accept.genesis_hash != hello.genesis_hash
        || accept.client_nonce != hello.client_nonce
    {
        bail!("peer P2pAccept domain or client_nonce mismatch");
    }
    if let Some(allowlist) = allowed_peers {
        let peer_addr = Address::from_pubkey(&accept.peer_pubkey);
        if !allowlist.contains(&peer_addr) {
            bail!(
                "responder {} is not in allowed_peers roster",
                peer_addr.to_bech32m()
            );
        }
    }
    let a_tx = accept_transcript(
        accept.chain_id,
        &accept.genesis_hash,
        &accept.client_nonce,
        &accept.server_nonce,
        hello.node_sig_alg,
        &hello.node_pubkey,
        accept.peer_sig_alg,
        &accept.peer_pubkey,
        &kem.encapsulation_key,
        &accept.kem_ciphertext,
    );
    if !verify_signature(
        accept.peer_sig_alg,
        &accept.peer_pubkey,
        &a_tx,
        &accept.signature,
    ) {
        bail!("peer P2pAccept ML-DSA signature verification failed");
    }
    let shared_secret = kem.decapsulate(&accept.kem_ciphertext)?;
    Ok(derive_session(&shared_secret, &a_tx, true))
}

/// Hard per-frame wire cap preventing memory-amplification attacks on validator P2P links (`[N-04]`).
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Authenticated, replay-protected post-quantum P2P frame cipher built on `P2pSessionKey` (`[N-04]`).
/// Uses monotonic 64-bit sequence numbers + SHAKE256-CTR + SHA3-256 MAC.
pub struct P2pTransportChannel {
    session: P2pSessionKey,
    tx_seq: u64,
    rx_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pFrame {
    pub seq: u64,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl P2pTransportChannel {
    pub fn new(session: P2pSessionKey) -> Self {
        Self {
            session,
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    fn keystream(key: &[u8; 32], seq: u64, len: usize) -> Vec<u8> {
        let mut seed = Vec::with_capacity(56);
        seed.extend_from_slice(b"fort:p2p:stream:v1:");
        seed.extend_from_slice(key);
        seed.extend_from_slice(&seq.to_le_bytes());
        fort_crypto::shake256_xof(&seed, len)
    }

    fn compute_mac(key: &[u8; 32], seq: u64, ct: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + ct.len());
        buf.extend_from_slice(b"fort:p2p:mac:v1:");
        buf.extend_from_slice(key);
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        buf.extend_from_slice(ct);
        sha3_256(&buf)
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<P2pFrame> {
        if plaintext.len() > MAX_P2P_FRAME_BYTES {
            bail!(
                "P2P frame payload {} exceeds max {} bytes",
                plaintext.len(),
                MAX_P2P_FRAME_BYTES
            );
        }
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("P2P session sequence exhausted; rekey required"))?;
        let ks = Self::keystream(&self.session.tx_key, seq, plaintext.len());
        let ciphertext: Vec<u8> = plaintext.iter().zip(ks.iter()).map(|(p, k)| p ^ k).collect();
        let mac = Self::compute_mac(&self.session.tx_key, seq, &ciphertext);
        Ok(P2pFrame {
            seq,
            ciphertext,
            mac,
        })
    }

    pub fn open_frame(&mut self, frame: &P2pFrame) -> Result<Vec<u8>> {
        if frame.ciphertext.len() > MAX_P2P_FRAME_BYTES {
            bail!("P2P frame exceeds MAX_P2P_FRAME_BYTES");
        }
        if frame.seq != self.rx_seq {
            bail!(
                "P2P frame sequence mismatch (replay/out-of-order): got {}, expected {}",
                frame.seq,
                self.rx_seq
            );
        }
        let expected_mac = Self::compute_mac(&self.session.rx_key, frame.seq, &frame.ciphertext);
        if !bool::from(expected_mac.ct_eq(&frame.mac)) {
            bail!("P2P frame MAC verification failed");
        }
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("P2P rx sequence exhausted"))?;
        let ks = Self::keystream(&self.session.rx_key, frame.seq, frame.ciphertext.len());
        Ok(frame
            .ciphertext
            .iter()
            .zip(ks.iter())
            .map(|(c, k)| c ^ k)
            .collect())
    }
}

/// BIP-152-inspired compact block announcement (`[N-01]`): propagates the signed block header +
/// 8-byte salted short transaction IDs instead of multi-megabyte ML-DSA/ML-KEM witnesses,
/// slashing validator gossip bandwidth by >99% when peers already hold transactions in mempool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactBlockAnnouncement {
    pub header: crate::types::BlockHeader,
    pub short_tx_ids: Vec<[u8; 8]>,
}

impl CompactBlockAnnouncement {
    pub fn short_id(header_hash: &[u8; 32], tx_hash: &[u8; 32]) -> [u8; 8] {
        let mut buf = Vec::with_capacity(80);
        buf.extend_from_slice(b"fort:cmpct:v1:");
        buf.extend_from_slice(header_hash);
        buf.extend_from_slice(tx_hash);
        let h = sha3_256(&buf);
        let mut out = [0u8; 8];
        out.copy_from_slice(&h[..8]);
        out
    }

    pub fn from_block(block: &crate::types::Block) -> Self {
        let hdr_hash = block.header.block_hash();
        let short_tx_ids = block
            .txs
            .iter()
            .map(|tx| Self::short_id(&hdr_hash, &tx.tx_hash()))
            .collect();
        Self {
            header: block.header.clone(),
            short_tx_ids,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_m05_p2p_handshake_enforces_allowlist_and_binds_identity() {
        let val_a = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let val_b = PqKeypair::generate(SigAlg::MlDsa87).unwrap();
        let rogue = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let genesis = [0x42u8; 32];

        let (hello, kem_a) = initiate_p2p_handshake(&val_a, 4314, genesis).unwrap();
        // Responder rejects initiator not in allowlist.
        assert!(respond_p2p_handshake(&val_b, 4314, genesis, &hello, Some(&[rogue.address()])).is_err());
        // Allowed initiator succeeds.
        let (accept, sess_b) =
            respond_p2p_handshake(&val_b, 4314, genesis, &hello, Some(&[val_a.address()])).unwrap();
        // Initiator rejects responder not in allowlist.
        assert!(finalize_p2p_handshake(&hello, &kem_a, &accept, Some(&[rogue.address()])).is_err());
        let sess_a =
            finalize_p2p_handshake(&hello, &kem_a, &accept, Some(&[val_b.address()])).unwrap();
        assert_eq!(sess_a.tx_key, sess_b.rx_key);
        assert_eq!(sess_a.rx_key, sess_b.tx_key);

        // Mutating node_sig_alg invalidates hello transcript binding.
        let mut tampered_hello = hello.clone();
        tampered_hello.node_sig_alg = SigAlg::MlDsa87;
        assert!(respond_p2p_handshake(&val_b, 4314, genesis, &tampered_hello, None).is_err());
    }
}
