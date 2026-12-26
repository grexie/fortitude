//! Pluggable Validator Signer Abstraction (`v0.6.0`, `FIP-109`).
//!
//! Decouples consensus signing (`BftVote`, `BlockHeader`, `StateCheckpoint`, `P2pHello`) from
//! in-process raw key storage so institutional operators can swap `LocalKeypairSigner` for an
//! HSM, KMS, or mTLS remote signer daemon (see `docs/REMOTE-SIGNER.md`).

use crate::address::Address;
use crate::pq::{sha3_256, PqKeypair, SigAlg};
use anyhow::{bail, Result};

/// Canonical domain prefixes enforced by [`ValidatorSigner`] so no HSM/KMS backend acts as an
/// arbitrary blind-signing oracle (`[D-MED-01]`).
pub const DOMAIN_BFT_VOTE: &[u8] = b"fort:bft:vote:v1:";
pub const DOMAIN_BLOCK_HEADER_V3: &[u8] = b"fort:blk:hdr:v3:";
pub const DOMAIN_BLOCK_HEADER_V4: &[u8] = b"fort:blk:hdr:v4:";
pub const DOMAIN_BLOCK_HEADER_V5: &[u8] = b"fort:blk:hdr:v5:";
pub const DOMAIN_CHECKPOINT: &[u8] = b"fort:ckpt:v2:";
pub const DOMAIN_P2P_HELLO: &[u8] = b"fort:p2p:hello:v3:";
pub const DOMAIN_P2P_ACCEPT: &[u8] = b"fort:p2p:accept:v3:";
pub const DOMAIN_P2P_REKEY_INIT: &[u8] = b"fort:p2p:rekey:init:v1:";
pub const DOMAIN_P2P_REKEY_ACK: &[u8] = b"fort:p2p:rekey:ack:v1:";
pub const DOMAIN_SNAPSHOT_MANIFEST: &[u8] = b"fort:snap:fortss01:sig:v1:";

/// Typed, domain-separated validator signing interface implemented by local WAL-backed signers
/// and remote HSM/mTLS validator signers.
///
/// Every method accepts the canonical domain-prefixed preimage rather than an opaque 32-byte
/// digest so remote signers can parse and enforce height/round anti-equivocation rules before
/// producing a signature.
pub trait ValidatorSigner: Send + Sync {
    fn address(&self) -> Address;
    fn sig_alg(&self) -> SigAlg;
    fn pubkey(&self) -> &[u8];
    fn sign_bft_vote_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>>;
    fn sign_block_header_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>>;
    fn sign_checkpoint_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>>;
    fn sign_p2p_transcript(&self, preimage: &[u8]) -> Result<Vec<u8>>;
    fn sign_snapshot_manifest_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>>;
}

/// Default in-process post-quantum signer backed by an `ML-DSA-65`/`ML-DSA-87`/`SLH-DSA` keypair.
#[derive(Clone)]
pub struct LocalKeypairSigner {
    keypair: PqKeypair,
}

impl LocalKeypairSigner {
    pub fn new(keypair: PqKeypair) -> Self {
        Self { keypair }
    }

    pub fn keypair(&self) -> &PqKeypair {
        &self.keypair
    }

    fn sign_checked_preimage(&self, preimage: &[u8], allowed_prefixes: &[&[u8]]) -> Result<Vec<u8>> {
        if !allowed_prefixes.iter().any(|p| preimage.starts_with(p)) {
            bail!("validator signer rejected preimage with unexpected domain prefix");
        }
        let digest = sha3_256(preimage);
        self.keypair.sign(&digest)
    }
}

impl ValidatorSigner for LocalKeypairSigner {
    fn address(&self) -> Address {
        self.keypair.address()
    }

    fn sig_alg(&self) -> SigAlg {
        self.keypair.alg
    }

    fn pubkey(&self) -> &[u8] {
        &self.keypair.pubkey
    }

    fn sign_bft_vote_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked_preimage(preimage, &[DOMAIN_BFT_VOTE])
    }

    fn sign_block_header_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked_preimage(
            preimage,
            &[
                DOMAIN_BLOCK_HEADER_V3,
                DOMAIN_BLOCK_HEADER_V4,
                DOMAIN_BLOCK_HEADER_V5,
            ],
        )
    }

    fn sign_checkpoint_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked_preimage(preimage, &[DOMAIN_CHECKPOINT])
    }

    fn sign_p2p_transcript(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked_preimage(
            preimage,
            &[
                DOMAIN_P2P_HELLO,
                DOMAIN_P2P_ACCEPT,
                DOMAIN_P2P_REKEY_INIT,
                DOMAIN_P2P_REKEY_ACK,
            ],
        )
    }

    fn sign_snapshot_manifest_preimage(&self, preimage: &[u8]) -> Result<Vec<u8>> {
        self.sign_checked_preimage(preimage, &[DOMAIN_SNAPSHOT_MANIFEST])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::verify_signature;

    #[test]
    fn local_keypair_signer_enforces_domain_separation() {
        let kp = PqKeypair::generate(SigAlg::MlDsa65).unwrap();
        let signer = LocalKeypairSigner::new(kp);

        let vote_pre = b"fort:bft:vote:v1:payload";
        let vote_sig = signer.sign_bft_vote_preimage(vote_pre).unwrap();
        assert!(verify_signature(
            signer.sig_alg(),
            signer.pubkey(),
            &sha3_256(vote_pre),
            &vote_sig
        ));

        // Cross-domain calls must fail closed!
        assert!(signer.sign_bft_vote_preimage(b"fort:ckpt:v2:wrong").is_err());
        assert!(signer.sign_checkpoint_preimage(vote_pre).is_err());
        assert!(signer.sign_block_header_preimage(b"arbitrary-bytes").is_err());
        assert!(signer.sign_p2p_transcript(b"fort:bft:vote:v1:wrong").is_err());
        assert!(signer.sign_snapshot_manifest_preimage(b"wrong").is_err());

        let ckpt_pre = b"fort:ckpt:v2:payload";
        let ckpt_sig = signer.sign_checkpoint_preimage(ckpt_pre).unwrap();
        assert!(verify_signature(
            signer.sig_alg(),
            signer.pubkey(),
            &sha3_256(ckpt_pre),
            &ckpt_sig
        ));
    }
}
