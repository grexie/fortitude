//! Post-Quantum Validator P2P Handshake (`ML-KEM-768` + `ML-DSA-65`).
//!
//! Used by Phase 2 BFT validator peers to establish quantum-resistant encrypted
//! and mutually authenticated transport session keys bound to `(chain_id, genesis_hash, nonces)` (`[L-02]`).

use anyhow::{bail, Result};
use fort_crypto::{random_bytes, sha3_256, verify_signature, Address, KemKeypair, PqKeypair, SigAlg};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Wire capability bit: peer supports binary-packed `PT_TAG_BFT_PROPOSAL` (`0x05`) and `PT_TAG_TX` (`0x06`),
/// avoiding 3.6× JSON integer-array expansion on shielded `FTKOAL01` STARK proofs (`v0.8.2`).
pub const P2P_WIRE_CAP_BINARY_BFT_TX: u32 = 1 << 0;
/// Bitmask of all P2P wire capabilities supported by this binary.
pub const P2P_LOCAL_WIRE_CAPS: u32 = P2P_WIRE_CAP_BINARY_BFT_TX;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pHello {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub client_nonce: [u8; 32],
    pub node_sig_alg: SigAlg,
    pub node_pubkey: Vec<u8>,
    pub kem_encapsulation_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub wire_caps: u32,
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
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub wire_caps: u32,
}

/// 3rd handshake flight proving initiator liveliness and possession of the ML-KEM-768 decapsulation
/// key BEFORE the responder allocates a peer slot or ever attributes misbehavior to `peer_id` (`[B-C01]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pConfirm {
    pub mac: [u8; 32],
}

#[derive(Clone, PartialEq, Eq)]
pub struct P2pSessionKey {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    /// Symmetric confirmation MAC `sha3_256("fort:p2p:confirm:v1:" || i2r || accept_transcript)` (`[B-C01]`).
    pub confirm_mac: [u8; 32],
}

impl std::fmt::Debug for P2pSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pSessionKey")
            .field("tx_key", &"[REDACTED]")
            .field("rx_key", &"[REDACTED]")
            .field("confirm_mac", &"[REDACTED]")
            .finish()
    }
}

fn zeroize_32(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl Drop for P2pSessionKey {
    fn drop(&mut self) {
        zeroize_32(&mut self.tx_key);
        zeroize_32(&mut self.rx_key);
        zeroize_32(&mut self.confirm_mac);
    }
}

fn sig_alg_tag(alg: SigAlg) -> u8 {
    match alg {
        SigAlg::MlDsa65 => 1,
        SigAlg::MlDsa87 => 2,
        SigAlg::SlhDsaShake128f => 3,
    }
}

fn hello_transcript_preimage(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    node_sig_alg: SigAlg,
    node_pubkey: &[u8],
    kem_ek: &[u8],
    wire_caps: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(116 + node_pubkey.len() + kem_ek.len());
    buf.extend_from_slice(b"fort:p2p:hello:v4:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(client_nonce);
    buf.push(sig_alg_tag(node_sig_alg));
    buf.extend_from_slice(&(node_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(node_pubkey);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    buf.extend_from_slice(&wire_caps.to_le_bytes());
    buf
}

fn hello_transcript(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    client_nonce: &[u8; 32],
    node_sig_alg: SigAlg,
    node_pubkey: &[u8],
    kem_ek: &[u8],
    wire_caps: u32,
) -> [u8; 32] {
    sha3_256(&hello_transcript_preimage(
        chain_id,
        genesis_hash,
        client_nonce,
        node_sig_alg,
        node_pubkey,
        kem_ek,
        wire_caps,
    ))
}

#[allow(clippy::too_many_arguments)]
fn accept_transcript_preimage(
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
    hello_wire_caps: u32,
    accept_wire_caps: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        168 + node_pubkey.len() + peer_pubkey.len() + kem_ek.len() + kem_ct.len(),
    );
    buf.extend_from_slice(b"fort:p2p:accept:v4:");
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
    buf.extend_from_slice(&hello_wire_caps.to_le_bytes());
    buf.extend_from_slice(&accept_wire_caps.to_le_bytes());
    buf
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
    hello_wire_caps: u32,
    accept_wire_caps: u32,
) -> [u8; 32] {
    sha3_256(&accept_transcript_preimage(
        chain_id,
        genesis_hash,
        client_nonce,
        server_nonce,
        node_sig_alg,
        node_pubkey,
        peer_sig_alg,
        peer_pubkey,
        kem_ek,
        kem_ct,
        hello_wire_caps,
        accept_wire_caps,
    ))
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

    let mut cm = Vec::with_capacity(84);
    cm.extend_from_slice(b"fort:p2p:confirm:v1:");
    cm.extend_from_slice(&i2r);
    cm.extend_from_slice(transcript_hash);
    let confirm_mac = sha3_256(&cm);

    if is_initiator {
        P2pSessionKey {
            tx_key: i2r,
            rx_key: r2i,
            confirm_mac,
        }
    } else {
        P2pSessionKey {
            tx_key: r2i,
            rx_key: i2r,
            confirm_mac,
        }
    }
}

/// Verifies the initiator's 3rd-flight `P2pConfirm` MAC in constant time (`[B-C01]`).
pub fn verify_p2p_confirm(session: &P2pSessionKey, confirm: &P2pConfirm) -> bool {
    bool::from(session.confirm_mac.ct_eq(&confirm.mac))
}

/// Initiator creates an authenticated `P2pHello` via `ValidatorSigner` (`PQ-007`).
pub fn initiate_p2p_handshake_with_signer(
    signer: &dyn fort_crypto::ValidatorSigner,
    chain_id: u64,
    genesis_hash: [u8; 32],
) -> Result<(P2pHello, KemKeypair)> {
    let kem = KemKeypair::generate()?;
    let client_nonce = random_bytes::<32>()?;
    let preimage = hello_transcript_preimage(
        chain_id,
        &genesis_hash,
        &client_nonce,
        signer.sig_alg(),
        signer.pubkey(),
        &kem.encapsulation_key,
        P2P_LOCAL_WIRE_CAPS,
    );
    let signature = signer.sign_p2p_transcript(&preimage)?;
    Ok((
        P2pHello {
            chain_id,
            genesis_hash,
            client_nonce,
            node_sig_alg: signer.sig_alg(),
            node_pubkey: signer.pubkey().to_vec(),
            kem_encapsulation_key: kem.encapsulation_key.clone(),
            signature,
            wire_caps: P2P_LOCAL_WIRE_CAPS,
        },
        kem,
    ))
}

/// Initiator creates an authenticated `P2pHello` advertising a fresh ML-KEM-768 key
/// bound to `(chain_id, genesis_hash, client_nonce)`.
pub fn initiate_p2p_handshake(
    identity: &PqKeypair,
    chain_id: u64,
    genesis_hash: [u8; 32],
) -> Result<(P2pHello, KemKeypair)> {
    let signer = fort_crypto::LocalKeypairSigner::new(identity.clone());
    initiate_p2p_handshake_with_signer(&signer, chain_id, genesis_hash)
}

/// Responder verifies chain domain, optional peer allowlist (`[NODE-M05]`), and initiator's
/// ML-DSA signature, encapsulates an ML-KEM-768 shared secret, signs the full transcript
/// via `ValidatorSigner` (`PQ-007`), and returns `(P2pAccept, P2pSessionKey)`.
pub fn respond_p2p_handshake_with_signer(
    signer: &dyn fort_crypto::ValidatorSigner,
    expected_chain_id: u64,
    expected_genesis_hash: [u8; 32],
    hello: &P2pHello,
    allowed_peers: Option<&[Address]>,
) -> Result<(P2pAccept, P2pSessionKey)> {
    if hello.chain_id != expected_chain_id || hello.genesis_hash != expected_genesis_hash {
        bail!("peer P2pHello chain_id / genesis_hash mismatch");
    }
    if hello.node_pubkey.as_slice() == signer.pubkey() {
        bail!("refusing P2pHello self-handshake");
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
        hello.wire_caps,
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
    let a_pre = accept_transcript_preimage(
        hello.chain_id,
        &hello.genesis_hash,
        &hello.client_nonce,
        &server_nonce,
        hello.node_sig_alg,
        &hello.node_pubkey,
        signer.sig_alg(),
        signer.pubkey(),
        &hello.kem_encapsulation_key,
        &kem_ciphertext,
        hello.wire_caps,
        P2P_LOCAL_WIRE_CAPS,
    );
    let a_tx = sha3_256(&a_pre);
    let signature = signer.sign_p2p_transcript(&a_pre)?;
    let session = derive_session(&shared_secret, &a_tx, false);
    Ok((
        P2pAccept {
            chain_id: hello.chain_id,
            genesis_hash: hello.genesis_hash,
            client_nonce: hello.client_nonce,
            server_nonce,
            peer_sig_alg: signer.sig_alg(),
            peer_pubkey: signer.pubkey().to_vec(),
            kem_ciphertext,
            signature,
            wire_caps: P2P_LOCAL_WIRE_CAPS,
        },
        session,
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
    let signer = fort_crypto::LocalKeypairSigner::new(identity.clone());
    respond_p2p_handshake_with_signer(
        &signer,
        expected_chain_id,
        expected_genesis_hash,
        hello,
        allowed_peers,
    )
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
    if accept.peer_pubkey == hello.node_pubkey {
        bail!("refusing P2pAccept self-handshake");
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
        hello.wire_caps,
        accept.wire_caps,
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

/// Split outbound direction cipher for lock-free full-duplex TCP writer tasks (`[B-C04]`).
pub struct P2pTxCipher {
    key: [u8; 32],
    seq: u64,
}

impl Drop for P2pTxCipher {
    fn drop(&mut self) {
        zeroize_32(&mut self.key);
    }
}

impl P2pTxCipher {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn rekey(&mut self, new_key: [u8; 32]) {
        zeroize_32(&mut self.key);
        self.key = new_key;
        self.seq = 0;
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<P2pFrame> {
        if plaintext.len() > MAX_P2P_FRAME_BYTES {
            bail!(
                "P2P frame payload {} exceeds max {} bytes",
                plaintext.len(),
                MAX_P2P_FRAME_BYTES
            );
        }
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("P2P session sequence exhausted; rekey required"))?;
        let ks = P2pTransportChannel::keystream(&self.key, seq, plaintext.len());
        let ciphertext: Vec<u8> = plaintext.iter().zip(ks.iter()).map(|(p, k)| p ^ k).collect();
        let mac = P2pTransportChannel::compute_mac(&self.key, seq, &ciphertext);
        Ok(P2pFrame {
            seq,
            ciphertext,
            mac,
        })
    }
}

/// Split inbound direction cipher for lock-free full-duplex TCP reader tasks (`[B-C04]`).
pub struct P2pRxCipher {
    key: [u8; 32],
    seq: u64,
}

impl Drop for P2pRxCipher {
    fn drop(&mut self) {
        zeroize_32(&mut self.key);
    }
}

impl P2pRxCipher {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn rekey(&mut self, new_key: [u8; 32]) {
        zeroize_32(&mut self.key);
        self.key = new_key;
        self.seq = 0;
    }

    pub fn open_frame(&mut self, frame: &P2pFrame) -> Result<Vec<u8>> {
        if frame.ciphertext.len() > MAX_P2P_FRAME_BYTES {
            bail!("P2P frame exceeds MAX_P2P_FRAME_BYTES");
        }
        if frame.seq != self.seq {
            bail!(
                "P2P frame sequence mismatch (replay/out-of-order): got {}, expected {}",
                frame.seq,
                self.seq
            );
        }
        let expected_mac = P2pTransportChannel::compute_mac(&self.key, frame.seq, &frame.ciphertext);
        if !bool::from(expected_mac.ct_eq(&frame.mac)) {
            bail!("P2P frame MAC verification failed");
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("P2P rx sequence exhausted"))?;
        let ks = P2pTransportChannel::keystream(&self.key, frame.seq, frame.ciphertext.len());
        Ok(frame
            .ciphertext
            .iter()
            .zip(ks.iter())
            .map(|(c, k)| c ^ k)
            .collect())
    }
}

/// Computes the symmetric session fingerprint for any `(tx_key, rx_key)` pair (`[B-C04]`).
pub fn session_key_fingerprint(tx_key: &[u8; 32], rx_key: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(88);
    buf.extend_from_slice(b"fort:p2p:sessfp:v1:");
    if tx_key <= rx_key {
        buf.extend_from_slice(tx_key);
        buf.extend_from_slice(rx_key);
    } else {
        buf.extend_from_slice(rx_key);
        buf.extend_from_slice(tx_key);
    }
    sha3_256(&buf)
}

impl P2pTransportChannel {
    pub fn new(session: P2pSessionKey) -> Self {
        Self {
            session,
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    /// Splits the channel into independent `(tx, rx, session_fingerprint)` halves for concurrent
    /// full-duplex TCP writer/reader tasks (`[B-C04]`).
    pub fn into_split(self) -> (P2pTxCipher, P2pRxCipher, [u8; 32]) {
        let fp = self.session_fingerprint();
        let tx = P2pTxCipher {
            key: self.session.tx_key,
            seq: self.tx_seq,
        };
        let rx = P2pRxCipher {
            key: self.session.rx_key,
            seq: self.rx_seq,
        };
        (tx, rx, fp)
    }

    pub fn tx_seq(&self) -> u64 {
        self.tx_seq
    }

    pub fn rx_seq(&self) -> u64 {
        self.rx_seq
    }

    /// Commits a symmetric fingerprint of the current session keys (symmetric across initiator/responder)
    /// so in-band `ML-KEM-768` rekeying binds seamlessly to the active session transcript.
    pub fn session_fingerprint(&self) -> [u8; 32] {
        session_key_fingerprint(&self.session.tx_key, &self.session.rx_key)
    }

    /// Rotates ONLY the outbound (`tx`) key & sequence counter for race-free full-duplex rekeying (`v0.6.0`).
    pub fn rekey_tx(&mut self, new_tx_key: [u8; 32]) {
        zeroize_32(&mut self.session.tx_key);
        self.session.tx_key = new_tx_key;
        self.tx_seq = 0;
    }

    /// Rotates ONLY the inbound (`rx`) key & sequence counter for race-free full-duplex rekeying (`v0.6.0`).
    pub fn rekey_rx(&mut self, new_rx_key: [u8; 32]) {
        zeroize_32(&mut self.session.rx_key);
        self.session.rx_key = new_rx_key;
        self.rx_seq = 0;
    }

    /// Atomically rotates both session keys and resets frame sequence counters.
    pub fn rekey(&mut self, new_session: P2pSessionKey) {
        self.rekey_tx(new_session.tx_key);
        self.rekey_rx(new_session.rx_key);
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
        // [B-L05] Use `TxEnvelope::tx_hash_parts(body, wit)` so short IDs match mempool `TxEnvelope::tx_hash()`!
        let short_tx_ids = block
            .txs
            .iter()
            .zip(block.witnesses.iter())
            .map(|(body, wit)| Self::short_id(&hdr_hash, &crate::types::TxEnvelope::tx_hash_parts(body, wit)))
            .collect();
        Self {
            header: block.header.clone(),
            short_tx_ids,
        }
    }
}

/// Hard chunk payload budget staying safely below `MAX_P2P_FRAME_BYTES` (4 MiB) after binary/MAC framing (`v0.6.0`).
pub const P2P_CHUNK_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Maximum total reassembled stream payload aligned with inbound & outbound chunk caps (`NETWORK-013`, `128 MiB + 4 KiB`).
pub const MAX_P2P_STREAM_REASSEMBLY_BYTES: usize = crate::packed::P2P_PROPOSAL_META_LIMIT + 4096;

/// Canonical domain-separated signing preimage for `P2pMessage::BftCompactSealedProposal`
/// (`NETWORK-003`), prefixed with `fort:bft:prop:v2:compact:` so `ValidatorSigner::sign_bft_proposal_preimage`
/// authenticates `batch_ids`, `skeleton_block_packed`, and `compact_receipts_postcard` cleanly!
pub fn compact_sealed_proposal_signing_preimage(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    proposal_meta_json: &[u8],
    batch_ids: &[[u8; 32]],
    single_seal_mode: bool,
    skeleton_block_packed: &[u8],
    compact_receipts_postcard: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(200 + batch_ids.len() * 32);
    buf.extend_from_slice(b"fort:bft:prop:v2:compact:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(genesis_hash);
    buf.extend_from_slice(&sha3_256(proposal_meta_json));
    buf.extend_from_slice(&(batch_ids.len() as u32).to_le_bytes());
    for bid in batch_ids {
        buf.extend_from_slice(bid);
    }
    buf.push(u8::from(single_seal_mode));
    buf.extend_from_slice(&sha3_256(skeleton_block_packed));
    buf.extend_from_slice(&sha3_256(compact_receipts_postcard));
    buf
}

/// Canonical signing digest for `P2pMessage::BftCompactSealedProposal` metadata (`NETWORK-003`),
/// authenticated by the active proposer BEFORE acquiring `compact_prop_sem`!
pub fn compact_sealed_proposal_signing_digest(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    proposal_meta_json: &[u8],
    batch_ids: &[[u8; 32]],
    single_seal_mode: bool,
    skeleton_block_packed: &[u8],
    compact_receipts_postcard: &[u8],
) -> [u8; 32] {
    sha3_256(&compact_sealed_proposal_signing_preimage(
        chain_id,
        genesis_hash,
        proposal_meta_json,
        batch_ids,
        single_seal_mode,
        skeleton_block_packed,
        compact_receipts_postcard,
    ))
}

/// Authenticated in-band `ML-KEM-768` session rekey initiation (`v0.6.0`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pRekeyInit {
    pub nonce: [u8; 32],
    pub kem_encapsulation_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Authenticated in-band `ML-KEM-768` session rekey acknowledgement (`v0.6.0`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pRekeyAck {
    pub init_nonce: [u8; 32],
    pub ack_nonce: [u8; 32],
    pub kem_ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

fn rekey_init_preimage(
    session_fp: &[u8; 32],
    sender_pubkey: &[u8],
    nonce: &[u8; 32],
    kem_ek: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(112 + sender_pubkey.len() + kem_ek.len());
    buf.extend_from_slice(b"fort:p2p:rekey:init:v1:");
    buf.extend_from_slice(session_fp);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(sender_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(sender_pubkey);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    buf
}

fn rekey_init_digest(
    session_fp: &[u8; 32],
    sender_pubkey: &[u8],
    nonce: &[u8; 32],
    kem_ek: &[u8],
) -> [u8; 32] {
    sha3_256(&rekey_init_preimage(session_fp, sender_pubkey, nonce, kem_ek))
}

#[allow(clippy::too_many_arguments)]
fn rekey_ack_preimage(
    session_fp: &[u8; 32],
    init_pubkey: &[u8],
    ack_pubkey: &[u8],
    init_nonce: &[u8; 32],
    ack_nonce: &[u8; 32],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        160 + init_pubkey.len() + ack_pubkey.len() + kem_ek.len() + kem_ct.len(),
    );
    buf.extend_from_slice(b"fort:p2p:rekey:ack:v1:");
    buf.extend_from_slice(session_fp);
    buf.extend_from_slice(init_nonce);
    buf.extend_from_slice(ack_nonce);
    buf.extend_from_slice(&(init_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(init_pubkey);
    buf.extend_from_slice(&(ack_pubkey.len() as u32).to_le_bytes());
    buf.extend_from_slice(ack_pubkey);
    buf.extend_from_slice(&(kem_ek.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ek);
    buf.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
    buf.extend_from_slice(kem_ct);
    buf
}

#[allow(clippy::too_many_arguments)]
fn rekey_ack_digest(
    session_fp: &[u8; 32],
    init_pubkey: &[u8],
    ack_pubkey: &[u8],
    init_nonce: &[u8; 32],
    ack_nonce: &[u8; 32],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    sha3_256(&rekey_ack_preimage(
        session_fp,
        init_pubkey,
        ack_pubkey,
        init_nonce,
        ack_nonce,
        kem_ek,
        kem_ct,
    ))
}

pub fn initiate_p2p_rekey_with_signer(
    signer: &dyn fort_crypto::ValidatorSigner,
    session_fp: &[u8; 32],
) -> Result<(P2pRekeyInit, KemKeypair)> {
    let kem = KemKeypair::generate()?;
    let nonce = random_bytes::<32>()?;
    let pre = rekey_init_preimage(session_fp, signer.pubkey(), &nonce, &kem.encapsulation_key);
    let signature = signer.sign_p2p_transcript(&pre)?;
    Ok((
        P2pRekeyInit {
            nonce,
            kem_encapsulation_key: kem.encapsulation_key.clone(),
            signature,
        },
        kem,
    ))
}

pub fn initiate_p2p_rekey(
    identity: &PqKeypair,
    session_fp: &[u8; 32],
) -> Result<(P2pRekeyInit, KemKeypair)> {
    let signer = fort_crypto::LocalKeypairSigner::new(identity.clone());
    initiate_p2p_rekey_with_signer(&signer, session_fp)
}

pub fn respond_p2p_rekey_with_signer(
    signer: &dyn fort_crypto::ValidatorSigner,
    peer_alg: SigAlg,
    peer_pubkey: &[u8],
    session_fp: &[u8; 32],
    init: &P2pRekeyInit,
) -> Result<(P2pRekeyAck, P2pSessionKey)> {
    let init_d = rekey_init_digest(session_fp, peer_pubkey, &init.nonce, &init.kem_encapsulation_key);
    if !verify_signature(peer_alg, peer_pubkey, &init_d, &init.signature) {
        bail!("P2P RekeyInit ML-DSA signature invalid");
    }
    let ack_nonce = random_bytes::<32>()?;
    let (kem_ct, shared_secret) = KemKeypair::encapsulate(&init.kem_encapsulation_key)?;
    let ack_pre = rekey_ack_preimage(
        session_fp,
        peer_pubkey,
        signer.pubkey(),
        &init.nonce,
        &ack_nonce,
        &init.kem_encapsulation_key,
        &kem_ct,
    );
    let ack_d = sha3_256(&ack_pre);
    let signature = signer.sign_p2p_transcript(&ack_pre)?;
    let new_session = derive_session(&shared_secret, &ack_d, false);
    Ok((
        P2pRekeyAck {
            init_nonce: init.nonce,
            ack_nonce,
            kem_ciphertext: kem_ct,
            signature,
        },
        new_session,
    ))
}

pub fn respond_p2p_rekey(
    identity: &PqKeypair,
    peer_alg: SigAlg,
    peer_pubkey: &[u8],
    session_fp: &[u8; 32],
    init: &P2pRekeyInit,
) -> Result<(P2pRekeyAck, P2pSessionKey)> {
    let signer = fort_crypto::LocalKeypairSigner::new(identity.clone());
    respond_p2p_rekey_with_signer(&signer, peer_alg, peer_pubkey, session_fp, init)
}

pub fn finalize_p2p_rekey(
    local_pubkey: &[u8],
    peer_alg: SigAlg,
    peer_pubkey: &[u8],
    session_fp: &[u8; 32],
    init: &P2pRekeyInit,
    kem: &KemKeypair,
    ack: &P2pRekeyAck,
) -> Result<P2pSessionKey> {
    if ack.init_nonce != init.nonce {
        bail!("P2P RekeyAck nonce mismatch");
    }
    let ack_d = rekey_ack_digest(
        session_fp,
        local_pubkey,
        peer_pubkey,
        &init.nonce,
        &ack.ack_nonce,
        &kem.encapsulation_key,
        &ack.kem_ciphertext,
    );
    if !verify_signature(peer_alg, peer_pubkey, &ack_d, &ack.signature) {
        bail!("P2P RekeyAck ML-DSA signature invalid");
    }
    let shared_secret = kem.decapsulate(&ack.kem_ciphertext)?;
    Ok(derive_session(&shared_secret, &ack_d, true))
}

/// Chunked framing envelope for P2P payloads exceeding `P2P_CHUNK_PAYLOAD_BYTES`
/// (supports 10 MiB V9 L2 blocks and 64 MiB `FORTAR01` historical archive blocks over `MAX_P2P_FRAME_BYTES`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pChunkFrame {
    pub stream_id: u64,
    pub chunk_idx: u32,
    pub total_chunks: u32,
    pub total_len: u32,
    pub data: Vec<u8>,
}

/// Canonical application-layer P2P protocol messages exchanged inside `P2pTransportChannel` (`v0.6.0`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    Ping {
        nonce: u64,
        height: u64,
        listen_port: u16,
    },
    Pong {
        nonce: u64,
        height: u64,
    },
    GetPeers,
    Peers {
        addrs: Vec<String>,
    },
    RekeyInit(P2pRekeyInit),
    RekeyAck(P2pRekeyAck),
    /// Sent by initiator under the old `tx_key` right before switching `tx_key` to the new session key,
    /// guaranteeing 100% race-free full-duplex key rotation with zero dropped in-flight frames.
    RekeyDone {
        init_nonce: [u8; 32],
    },
    /// Mempool gossip inventory announcement (capped at 128 hashes per message).
    TxInv {
        hashes: Vec<[u8; 32]>,
    },
    GetTx {
        hashes: Vec<[u8; 32]>,
    },
    Tx {
        tx: crate::types::TxEnvelope,
    },
    /// Protocol V14+ compact Proof Network `SealedBatch` (`N` stripped shielded `TxBody` payloads
    /// covered by one `~163 KiB` cold-verifiable `KoalaBatchSeal`).
    SealedBatch(crate::prover_network::SealedBatch),
    /// Protocol V14+ missing-batch pull for compact sealed-batch BFT proposal reconstruction.
    GetSealedBatches {
        batch_ids: Vec<[u8; 32]>,
    },
    /// Protocol V14+ compact BFT proposal referencing already-gossiped `SealedBatch`es by 32-byte
    /// `batch_id` (~250 KiB for 4,096 shielded txs instead of ~37 MiB JSON), authenticated by the
    /// proposer's signature `compact_sig` over `compact_sealed_proposal_signing_digest` (`NETWORK-003`).
    BftCompactSealedProposal {
        proposal_meta_json: Vec<u8>,
        batch_ids: Vec<[u8; 32]>,
        single_seal_mode: bool,
        skeleton_block_packed: Vec<u8>,
        compact_receipts_postcard: Vec<u8>,
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "fort_crypto::hex_serde::bytes")]
        compact_sig: Vec<u8>,
    },
    /// BIP-152-style compact block gossip & missing-tx pull.
    CompactBlock(CompactBlockAnnouncement),
    GetBlockTxn {
        block_hash: [u8; 32],
        missing_indices: Vec<u32>,
    },
    BlockTxn {
        block_hash: [u8; 32],
        txs: Vec<(u32, crate::types::TxEnvelope)>,
    },
    /// Multi-operator BFT consensus messages (validator plane only!).
    BftProposal(crate::bft_engine::BftProposalEnvelope),
    BftVote(crate::bft::BftVote),
    BftQc(crate::bft::QuorumCertificate),
    BftTimeoutCert(crate::bft::TimeoutCertificate),
    BftEquivocation(crate::bft::EquivocationEvidence),
    /// Peer-served historical block & delta sync (zero S3 required!).
    GetBlock {
        req_id: u64,
        height: u64,
    },
    BlockResponse {
        req_id: u64,
        height: u64,
        /// Raw `FORTAR01` packed archive block bytes (up to `ARCHIVE_LIMIT` = 64 MiB via chunking).
        packed_archive: Option<Vec<u8>>,
    },
    GetDelta {
        req_id: u64,
        from_height: u64,
        limit: u32,
    },
    DeltaResponse {
        req_id: u64,
        packed_delta: Option<Vec<u8>>,
    },
    /// FIP-113 chunked Merkle-verified snapshot sync over P2P (`FORTSS01`).
    GetSnapshotManifest {
        req_id: u64,
    },
    SnapshotManifestResponse {
        req_id: u64,
        manifest_json: Option<Vec<u8>>,
    },
    GetSnapshotChunk {
        req_id: u64,
        manifest_hash: [u8; 32],
        chunk_index: u32,
    },
    SnapshotChunkResponse {
        req_id: u64,
        manifest_hash: [u8; 32],
        chunk_index: u32,
        chunk_bytes: Option<Vec<u8>>,
        proof_hashes: Vec<[u8; 32]>,
    },
    GetFinalityCert {
        req_id: u64,
        height: u64,
    },
    FinalityCertResponse {
        req_id: u64,
        height: u64,
        cert_json: Option<Vec<u8>>,
    },
    /// Protocol V13 (`FIP-113`) Proof-of-Retrievability (PoR) peer challenge & chunk proof response.
    PorChallenge(crate::por::PorChallenge),
    PorChunkResponse(crate::por::PorChunkResponse),
    /// Bounded stream chunk reassembled into an inner serialized `P2pMessage`.
    Chunk(P2pChunkFrame),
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

        // [B-C01] 3rd-flight P2pConfirm MAC matches initiator & responder, and rejects tampered MAC
        let good_confirm = P2pConfirm { mac: sess_a.confirm_mac };
        assert!(verify_p2p_confirm(&sess_b, &good_confirm));
        let mut bad_confirm = good_confirm;
        bad_confirm.mac[0] ^= 0xFF;
        assert!(!verify_p2p_confirm(&sess_b, &bad_confirm));

        // [B-M07] Self-handshake must fail closed
        assert!(respond_p2p_handshake(&val_a, 4314, genesis, &hello, None).is_err());

        // [B-L01] Debug output must redact session keys
        let dbg = format!("{sess_a:?}");
        assert!(dbg.contains("[REDACTED]"));
    }
}
