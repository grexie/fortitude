//! Post-Quantum Validator P2P Handshake (`ML-KEM-768` + `ML-DSA-65`).
//!
//! Used by Phase 2 BFT validator peers to establish quantum-resistant encrypted
//! and mutually authenticated transport session keys bound to `(chain_id, genesis_hash, nonces)` (`[L-02]`).

use anyhow::{bail, Result};
use fort_crypto::{random_bytes, sha3_256, verify_signature, KemKeypair, PqKeypair, SigAlg};
use serde::{Deserialize, Serialize};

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

fn hello_transcript(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    kem_ek: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(96 + kem_ek.len());
    buf.extend_from_slice(b"fort:p2p:hello:v2:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    sha3_256(&buf)
}

fn accept_transcript(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(140 + kem_ek.len() + kem_ct.len());
    buf.extend_from_slice(b"fort:p2p:accept:v2:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_nonce);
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
    let transcript = hello_transcript(chain_id, &genesis_hash, &client_nonce, &kem.encapsulation_key);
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

/// Responder verifies chain domain and initiator's ML-DSA signature, encapsulates an ML-KEM-768
/// shared secret, signs the full transcript, and returns `(P2pAccept, P2pSessionKey)`.
pub fn respond_p2p_handshake(
    identity: &PqKeypair,
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    hello: &P2pHello,
) -> Result<(P2pAccept, P2pSessionKey)> {
    if hello.chain_id != expected_chain_id || hello.genesis_hash != expected_genesis_hash {
        bail!("peer P2pHello chain_id / genesis_hash mismatch");
    }
    let h_tx = hello_transcript(
        hello.chain_id,
        &hello.genesis_hash,
        &hello.client_nonce,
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

/// Initiator verifies responder's chain domain, echoed `client_nonce`, and ML-DSA signature,
/// then decapsulates the ML-KEM-768 ciphertext.
pub fn finalize_p2p_handshake(
    hello: &P2pHello,
    kem: &KemKeypair,
    accept: &P2pAccept,
) -> Result<P2pSessionKey> {
    if accept.chain_id != hello.chain_id
        || accept.genesis_hash != hello.genesis_hash
        || accept.client_nonce != hello.client_nonce
    {
        bail!("peer P2pAccept domain or client_nonce mismatch");
    }
    let a_tx = accept_transcript(
        accept.chain_id,
        &accept.genesis_hash,
        &accept.client_nonce,
        &accept.server_nonce,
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
