# Fortitude Remote Validator Signer Protocol (`v0.7.1` / Protocol V12 Specification)

## 1. Purpose
Institutional validators can isolate `ML-DSA-65` / `ML-DSA-87` / `SLH-DSA` consensus private keys inside an air-gapped HSM or dedicated signing enclave so a compromised node host can never exfiltrate the validator seed or forge double-signed votes.

## 2. Rust Trait Interface (`fort_crypto::ValidatorSigner`)
Every method accepts the canonical domain-prefixed preimage rather than an opaque 32-byte digest so remote signers/HSMs never act as blind signing oracles and can enforce domain-specific anti-equivocation watermarks:

```rust
pub trait ValidatorSigner: Send + Sync {
    fn address(&self) -> Address;
    fn sig_alg(&self) -> SigAlg;
    fn pubkey(&self) -> &[u8];
    fn sign_bft_vote_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_block_header_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_checkpoint_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_p2p_transcript(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_snapshot_manifest_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
}
```
The default in-process implementation is `fort_crypto::LocalKeypairSigner` (enforcing `fort:bft:vote:v1:`, `fort:blk:hdr:v3:`/`v4:`/`v5:`, `fort:ckpt:v2:`, `fort:p2p:hello:v3:`/`accept:v3:`/`rekey:init:v1:`/`rekey:ack:v1:`, and `fort:snap:fortss01:sig:v1:` domain prefixes), paired with the durable SQLite + `<db>.signer.json` anti-equivocation WAL inside `fort-state`.

## 3. Recommended mTLS Remote Signer Wire Protocol
When implementing a remote signer daemon (e.g., KMS/YubiHSM/CloudHSM proxy), transport MUST use mutual TLS 1.3 (or an `ML-KEM-768` + `ML-DSA-65` `P2pTransportChannel`) with client certificate pinning and enforce the **identical** durable anti-equivocation rules inside the HSM/enclave boundary:

### Endpoints
1. `GET /v1/pubkey` → `{ "address": "fort1...", "sig_alg": "ml-dsa-65", "pubkey_hex": "..." }`
2. `POST /v1/sign/bft-vote` → Signs `b"fort:bft:vote:v1:"` (and paired `b"fort:ckpt:v2:"` on `commit`)
   - **Mandatory Signer-Side Watermark Rule:** Persist and `fsync` `(chain_id, height, round, vote_type) -> block_hash` BEFORE returning the signature. Reject any request attempting to sign a different `block_hash` at the same `(chain_id, height, round, vote_type)` or regressing below the finalized height watermark.
3. `POST /v1/sign/proposal` → Signs `b"fort:blk:hdr:v5:"` (Protocol V11/V12 with `FIP-104` `supply_root`) / `b"fort:blk:hdr:v4:"` (V10) / `b"fort:bft:prop:v1:"`
   - **Mandatory Signer-Side Rule:** Persist `(chain_id, height, round, "proposal") -> block_hash`; reject conflicting double-proposals at the same `(height, round)`.
4. `POST /v1/sign/p2p-handshake` → Signs `b"fort:p2p:hello:v3:"` / `b"fort:p2p:accept:v3:"` / `b"fort:p2p:rekey:init:v1:"` / `b"fort:p2p:rekey:ack:v1:"`
   - Domain separation guarantees P2P session transcripts can NEVER collide with consensus vote or block header digests.

## 4. Operational Fail-Closed Guarantees
- If the remote signer is unreachable or returns HTTP 409 (`EquivocationRefused`), `fort-node` MUST fail closed and skip voting in that round rather than falling back to a local seed.
- Latency budget: keep remote signer RTT `< 15 ms` (co-located AZ / hardware enclave) to maintain sub-second `300–500 ms` BFT slots.
