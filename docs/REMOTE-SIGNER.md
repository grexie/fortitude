# Fortitude Remote Validator Signer Protocol (`v0.8.9` / Protocol V16 Specification)

## 1. Purpose
Institutional validators can isolate `ML-DSA-65` / `ML-DSA-87` / `SLH-DSA` consensus private keys inside an air-gapped HSM or dedicated signing enclave so a compromised node host can never exfiltrate the validator seed or forge double-signed votes.

## 2. Rust Trait Interface (`fort_crypto::ValidatorSigner`) & Built-In Client (`fort_node::RemoteHttpSigner`)
Every method accepts the canonical domain-prefixed preimage rather than an opaque 32-byte digest so remote signers/HSMs never act as blind signing oracles and can enforce domain-specific anti-equivocation watermarks:

```rust
pub trait ValidatorSigner: Send + Sync {
    fn address(&self) -> Address;
    fn sig_alg(&self) -> SigAlg;
    fn pubkey(&self) -> &[u8];
    fn sign_bft_vote_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_bft_proposal_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_block_header_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_checkpoint_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_p2p_transcript(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn sign_snapshot_manifest_preimage(&self, preimage: &[u8]) -> anyhow::Result<Vec<u8>>;
}
```

Two production implementations ship in `fort`:
1. **`fort_crypto::LocalKeypairSigner`**: in-process signer fed via `--validator-seed-file` (mode-0600 file, never CLI argv) paired with the durable SQLite + `<db>.signer.json` anti-equivocation WAL inside `fort-state`.
2. **`fort_node::RemoteHttpSigner`**: enabled via `--remote-signer-url` (`FORT_REMOTE_SIGNER_URL`) and optional `--remote-signer-token-file` (`FORT_REMOTE_SIGNER_TOKEN_FILE`). Enforces HTTPS for all non-loopback endpoints, verifies `Address::from_pubkey(pubkey) == address` on startup, validates domain prefixes before sending, and locally verifies every returned PQ signature fail-closed.

## 3. Remote Signer Wire Protocol (`v0.8.9` / Protocol V16 Domains)
Transport MUST use HTTPS (TLS 1.3; mTLS recommended) or loopback HTTP to a co-located HSM/enclave proxy, and enforce the **identical** durable anti-equivocation watermark rules inside the HSM/enclave boundary:

### Endpoints
1. `GET /v1/pubkey` → `{ "address": "fort1...", "sig_alg": "ml-dsa-65", "pubkey_hex": "..." }`
2. `POST /v1/sign/bft-vote` → Body `{ "preimage_hex": "..." }` → `{ "signature_hex": "..." }`
   - Allowed domains: `b"fort:bft:vote:v3:"` (mandatory at Protocol V16+, binding `committee_root` + `profile`), `b"fort:bft:vote:v2:"`, `b"fort:bft:vote:v1:"`.
   - **Mandatory Signer-Side Watermark Rule:** Persist and `fsync` `(chain_id, height, round, vote_type) -> block_hash` BEFORE returning the signature. Return **HTTP 409** (`EquivocationRefused`) on any conflicting `block_hash` at the same `(chain_id, height, round, vote_type)` or any attempt to replace a locked block hash without a verified higher-round QC.
3. `POST /v1/sign/checkpoint` → Signs `b"fort:ckpt:v2:"` paired with `Commit` votes.
4. `POST /v1/sign/proposal` → Signs `b"fort:blk:hdr:v7:"` (mandatory `genesis_hash` at V16+), `b"fort:blk:hdr:v6:"`..`v3:`, `b"fort:bft:prop:v2:"`, `b"fort:bft:prop:v1:"`.
   - **Mandatory Signer-Side Rule:** Persist `(chain_id, height, round, "proposal") -> block_hash`; return **HTTP 409** on conflicting double-proposals at the same `(height, round)`.
5. `POST /v1/sign/p2p-handshake` → Signs `b"fort:p2p:hello:v3:"` / `b"fort:p2p:accept:v3:"` / `b"fort:p2p:rekey:init:v1:"` / `b"fort:p2p:rekey:ack:v1:"`.
6. `POST /v1/sign/snapshot-manifest` → Signs `b"fort:snap:fortss02:sig:v1:"` / `b"fort:snap:fortss01:sig:v1:"`.

## 4. CLI Usage & Operational Fail-Closed Guarantees
```bash
fort node \
  --role validator \
  --consensus bft \
  --chain-id 4134 \
  --genesis-file /etc/fortitude/mainnet-genesis.json \
  --remote-signer-url https://hsm-signer.internal:8443 \
  --remote-signer-token-file /run/secrets/remote-signer.token \
  --db /var/lib/fortitude/node.sqlite
```
- If the remote signer is unreachable, times out, returns HTTP 409 (`EquivocationRefused`), or returns a signature failing local PQ verification, `fort-node` fails closed and NEVER falls back to a local seed.
- `--remote-signer-url` and `--validator-seed-file` / `FORT_VALIDATOR_SEED_HEX` are mutually exclusive in `fort node`.
- Latency budget: keep remote signer RTT `< 15 ms` (co-located AZ / hardware enclave) to maintain sub-second `300–500 ms` BFT slots.
