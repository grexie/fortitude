//! Post-Quantum Validator P2P Handshake (`ML-KEM-768` + `ML-DSA-65`).
//!
//! Used by Phase 2 BFT validator peers to establish quantum-resistant encrypted
//! and mutually authenticated transport session keys.

use fort_crypto::{sha3_256, verify_signature, KemKeypair, PqKeypair, SigAlg};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pHello {
    pub node_sig_alg: SigAlg,
    pub node_pubkey: Vec<u8>,
    pub kem_encapsulation_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pAccept {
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

fn hello_transcript(kem_ek: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(24 + kem_ek.len());
    buf.extend_from_slice(b"fort:p2p:hello:v1:");
    buf.extend_from_slice(kem_ek);
    sha3_256(&buf)
}

fn accept_transcript(kem_ek: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(24 + kem_ek.len() + kem_ct.len());
    buf.extend_from_slice(b"fort:p2p:accept:v1:");
    buf.extend_from_slice(kem_ek);
    buf.extend_from_slice(kem_ct);
    sha3_256(&buf)
}

fn derive_session(shared_secret: &[u8; 32], is_initiator: bool) -> P2pSessionKey {
    let mut k1 = Vec::with_capacity(48);
    k1.extend_from_slice(b"fort:p2p:i2r:v1:");
    k1.extend_from_slice(shared_secret);
    let i2r = sha3_256(&k1);

    let mut k2 = Vec::with_capacity(48);
    k2.extend_from_slice(b"fort:p2p:r2i:v1:");
    k2.extend_from_slice(shared_secret);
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

/// Initiator creates an authenticated `P2pHello` advertising a fresh ML-KEM-768 key.
pub fn initiate_p2p_handshake(identity: &PqKeypair) -> Result<(P2pHello, KemKeypair)> {
    let kem = KemKeypair::generate()?;
    let transcript = hello_transcript(&kem.encapsulation_key);
    let signature = identity.sign(&transcript)?;
    Ok((
        P2pHello {
            node_sig_alg: identity.alg,
            node_pubkey: identity.pubkey.clone(),
            kem_encapsulation_key: kem.encapsulation_key.clone(),
            signature,
        },
        kem,
    ))
}

/// Responder verifies initiator's ML-DSA signature, encapsulates an ML-KEM-768 shared secret,
/// signs the transcript, and returns `(P2pAccept, P2pSessionKey)`.
pub fn respond_p2p_handshake(
    identity: &PqKeypair,
    hello: &P2pHello,
) -> Result<(P2pAccept, P2pSessionKey)> {
    let h_tx = hello_transcript(&hello.kem_encapsulation_key);
    if !verify_signature(
        hello.node_sig_alg,
        &hello.node_pubkey,
        &h_tx,
        &hello.signature,
    ) {
        bail!("peer P2pHello ML-DSA signature verification failed");
    }
    let (kem_ciphertext, shared_secret) = KemKeypair::encapsulate(&hello.kem_encapsulation_key)?;
    let a_tx = accept_transcript(&hello.kem_encapsulation_key, &kem_ciphertext);
    let signature = identity.sign(&a_tx)?;
    let session = derive_session(&shared_secret, false);
    Ok((
        P2pAccept {
            peer_sig_alg: identity.alg,
            peer_pubkey: identity.pubkey.clone(),
            kem_ciphertext,
            signature,
        },
        session,
    ))
}

/// Initiator verifies responder's ML-DSA signature and decapsulates the ML-KEM-768 ciphertext.
pub fn finalize_p2p_handshake(
    kem: &KemKeypair,
    accept: &P2pAccept,
) -> Result<P2pSessionKey> {
    let a_tx = accept_transcript(&kem.encapsulation_key, &accept.kem_ciphertext);
    if !verify_signature(
        accept.peer_sig_alg,
        &accept.peer_pubkey,
        &a_tx,
        &accept.signature,
    ) {
        bail!("peer P2pAccept ML-DSA signature verification failed");
    }
    let shared_secret = kem.decapsulate(&accept.kem_ciphertext)?;
    Ok(derive_session(&shared_secret, true))
}
