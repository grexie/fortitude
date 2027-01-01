# Security Policy & Release Verification (`NETWORK-003`)

## Supported Versions

Protocol **V18** (`v0.9.5+`) is the active supported release series on Maranaia Testnet (`chain_id = 4314`).

## Verifying Official Release Artifacts

Every official Fortitude release (`v0.8.11+`) published via `.github/workflows/release.yml` carries **three independent cryptographic verification layers**:

1. **GitHub SLSA Build Provenance Attestations (`actions/attest-build-provenance@v2`):**
   ```bash
   gh attestation verify fortitude-v0.8.11-linux-amd64.tar.gz --repo grexie/fortitude
   gh attestation verify SHA256SUMS.txt --repo grexie/fortitude
   ```

2. **Sigstore Cosign Keyless OIDC Signatures (`.sigstore.json`):**
   ```bash
   cosign verify-blob \
     --bundle SHA256SUMS.txt.sigstore.json \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     --certificate-identity-regexp "^https://github\.com/grexie/fortitude/\.github/workflows/release\.yml@refs/tags/v" \
     SHA256SUMS.txt
   ```

3. **Pinned Offline Ed25519 Release Signing Key (`deploy/release/RELEASE_SIGNING_KEY.pub`):**

To eliminate trust-on-first-use (TOFU), Fortitude pins its long-lived Ed25519 release signing public key in git at `deploy/release/RELEASE_SIGNING_KEY.pub` and mirrors it at `https://fortitude.grexie.com/specs/RELEASE_SIGNING_KEY.pub`:

```text
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAKmimRJZc7YeOWc5qmx7wVv8sSYKe9MF3QzeNSSSyPTM=
-----END PUBLIC KEY-----
```

   - **PEM SHA-256:** `2002bcb56077cf210ddfaa5c812ac7ce38027f7f5183956c799845a0484202db`
   - **SPKI DER SHA-256:** `032ebba52f4bfa1bf205753ed11b3ab18650a8d234c545d4d86a6f7b3e627bbc`

   Verify `SHA256SUMS.txt` against `SHA256SUMS.txt.sig` using the git-pinned public key:

   ```bash
   openssl pkeyutl -verify -pubin \
     -inkey deploy/release/RELEASE_SIGNING_KEY.pub \
     -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
   sha256sum -c SHA256SUMS.txt --ignore-missing
   ```

4. **npm Package Provenance (`libfortitude`):**
   ```bash
   npm audit signatures
   ```

## Reporting a Vulnerability (Bug Bounty Program — `FIP-120`)

Please report all security vulnerabilities privately through the official **Fortitude Bug Bounty Portal** at **[https://bounty.fortitude.grexie.com](https://bounty.fortitude.grexie.com)** (do **not** open public GitHub issues or DAO proposals for unpatched consensus, cryptographic, VM, contract, or wallet vulnerabilities).

Under [`specs/FIP-120.md`](./specs/FIP-120.md), the portal provides:
- **Anonymous Passkey Authentication:** FIDO2/WebAuthn passkeys with zero PRF wallet linkage and `0 FORT` fee or stake required.
- **Double-Layer Post-Quantum Encryption:** Client-side hybrid **`ML-KEM-1024 + X25519`** (`fort-bounty-pq-v1`, optional PGP fallback) encrypted to the published triage public key at **`https://bounty.fortitude.grexie.com/.well-known/bounty-keys`** (with `ML-DSA-65` cross-signed key history), plus independent server-side database at-rest `AES-256-GCM` encryption.
- **Verifiable Submission Timestamps:** Pre-mainnet reports receive portable **`BlockTSA`** (`blocktsa-merkle-sha512-v1`, Base Mainnet `8453`) inclusion proofs ahead of the irreversible Mainnet `4134` cutover; post-mainnet reports anchor directly on-chain via `FortitudeBugBountyProxy`.
- **Safe Harbour, Severity Rewards & Confidential Payouts:** Dedicated `2,100,000 FORT` (`30%` of Pool `3`) Bug Bounty pool with pre-mainnet (`105,000 FORT` bucket) and post-mainnet (`105,000` + `94,500 FORT/yr` bucket) severity schedules up to `5,000 FORT` per Critical finding (`2,500 – 5,000 FORT`), discretionary contributor tips up to `5,000 FORT`, confidential `ML-KEM-1024` shielded payouts, and Researcher MCP access (`https://bounty.fortitude.grexie.com/mcp`).

**Emergency Fallback Only:** If `https://bounty.fortitude.grexie.com` is unreachable, you may send a ciphertext encrypted to our published triage key (`/.well-known/bounty-keys`) to **security@grexie.com**.
