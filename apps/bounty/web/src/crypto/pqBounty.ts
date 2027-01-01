/**
 * 100% Client-Side Post-Quantum Cryptography for Fortitude Bug Bounty (`FIP-120`).
 *
 * Byte-for-byte compatible with `apps/bounty/solid-app/src/crypto.rs`:
 * - Hybrid `ML-KEM-1024 + X25519` + `HKDF-SHA3-256` + `AES-256-GCM` (`fort-bounty-pq-v1`)
 * - NIST FIPS 204 `ML-DSA-65` amendment keypair generation, amendment signing, and
 *   independent verification of `/.well-known/bounty-keys` + key rotation cross-signatures
 * - Exact `FIP-120` SHA3-256 `contentCommitment`, `payeeCommitment`, `amendmentKeyHash`,
 *   and `reportCommitment` (enforcing `finding <= 128 KiB`)
 */

import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { bech32m } from "@scure/base";
import type { PqEnvelope, PqTriagePublicKey, WellKnownBountyKeys } from "../api/types";
import { verifyBountyMainnetTag40 } from "./tag40";

export const PQ_ENVELOPE_VERSION = "fort-bounty-pq-v1" as const;
export const MAX_FINDING_BYTES = 128 * 1024; // 128 KiB
export const ONE_FORT_WEI = 1_000_000_000_000_000_000n;

const te = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u64Le(n: bigint | number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), true);
  return buf;
}

function u128Le(n: bigint): Uint8Array {
  const buf = new Uint8Array(16);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, n & 0xffff_ffff_ffff_ffffn, true);
  dv.setBigUint64(8, (n >> 64n) & 0xffff_ffff_ffff_ffffn, true);
  return buf;
}

/** Validates a 32-byte Bech32m `fort1...` address and returns canonical lowercase. */
export function validateFortAddress(addr: string): string {
  const clean = addr.trim().toLowerCase();
  if (!clean.startsWith("fort1")) {
    throw new Error("Payout address must be a valid Bech32m fort1... address");
  }
  const decoded = bech32m.decode(clean as `fort1${string}`, 128);
  if (decoded.prefix !== "fort") {
    throw new Error("Payout address must have HRP 'fort'");
  }
  const raw = bech32m.fromWords(decoded.words);
  if (raw.length !== 32) {
    throw new Error("fort1... address must decode to 32 bytes");
  }
  return clean;
}

/** Validates a FIP-119 commit-pinned GitHub blob URL (`40` lowercase hex commit SHA). */
export function validateFip119RationaleUrl(url: string): boolean {
  const u = url.trim();
  return /^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/blob\/[0-9a-f]{40}\/.+$/.test(u) &&
    !u.includes("/../") &&
    !u.endsWith("/..");
}

// ============================================================================
// Exact FIP-120 Commitment Formulas (matching solid-app/src/crypto.rs)
// ============================================================================

export function computePayeeCommitment(payoutAddress: string, payeeSalt32: Uint8Array): Uint8Array {
  if (payeeSalt32.length !== 32) throw new Error("payeeSalt must be 32 bytes");
  const canonical = payoutAddress.trim().toLowerCase();
  return sha3_256(concatBytes(te.encode("fort:bounty:payee:v1:"), te.encode(canonical), payeeSalt32));
}

/**
 * Exact on-chain `FortitudeBugBountyPayout.for` `tag40` payee commitment:
 *   `SHA3-256("fort:bounty:payee:tag:v1:" || rawTag32[32] || payeeSalt[32])`
 *
 * Strictly validates that `payoutTag40` is a 65-char `ft1...` tag40 whose 8-byte SHA3-256
 * checksum matches Mainnet (Chain 4134) + `FortitudeBugBountyProxy`.
 */
export function computeTag40PayeeCommitment(
  payoutTag40: string,
  payeeSalt32: Uint8Array
): { commitment: Uint8Array; canonicalTag40: string; rawTag32: Uint8Array } {
  if (payeeSalt32.length !== 32) throw new Error("payeeSalt must be 32 bytes");
  const verified = verifyBountyMainnetTag40(payoutTag40);
  const commitment = sha3_256(
    concatBytes(te.encode("fort:bounty:payee:tag:v1:"), verified.rawTag32, payeeSalt32)
  );
  return {
    commitment,
    canonicalTag40: verified.canonical,
    rawTag32: verified.rawTag32,
  };
}

/**
 * Exact on-chain `FortitudeBugBountyPayout.for` `contentCommitment`:
 *   `SHA3-256("fort:bounty:content:v1:" || finding_bytes || contentSalt[32] || encryptedBlobHash[32])`
 */
export function computeContentCommitment(
  findingUtf8: string,
  contentSalt32: Uint8Array,
  encryptedBlobSha3: Uint8Array
): Uint8Array {
  if (contentSalt32.length !== 32) throw new Error("contentSalt must be 32 bytes");
  if (encryptedBlobSha3.length !== 32) throw new Error("encryptedBlobHash must be 32 bytes");
  const bytes = te.encode(findingUtf8);
  if (bytes.length === 0) throw new Error("Finding description must not be empty");
  if (bytes.length > MAX_FINDING_BYTES) {
    throw new Error(`Finding exceeds 128 KiB limit (${bytes.length} > ${MAX_FINDING_BYTES} bytes)`);
  }
  return sha3_256(
    concatBytes(te.encode("fort:bounty:content:v1:"), bytes, contentSalt32, encryptedBlobSha3)
  );
}

/**
 * Exact on-chain `FortitudeBugBountyPayout.for` `amendmentKeyHash`:
 *   `SHA3-256(amendmentPubkeyBytes)` (no domain prefix).
 */
export function computeAmendmentKeyHash(amendmentPubkeyBytes: Uint8Array): Uint8Array {
  if (amendmentPubkeyBytes.length !== 1952) {
    throw new Error(`ML-DSA-65 public key must be 1952 bytes (got ${amendmentPubkeyBytes.length})`);
  }
  return sha3_256(amendmentPubkeyBytes);
}

/**
 * Exact on-chain `FortitudeBugBountyPayout.for` `reportCommitment`:
 *   `SHA3-256("fort:bounty:report:v1:" || u64_le(chainBinding) || contentCommitment[32] || payeeCommitment[32] || amendmentKeyHash[32] || salt[32])`
 */
export function computeReportCommitment(args: {
  chainBinding: number | bigint;
  contentCommitment: Uint8Array;
  payeeCommitment: Uint8Array;
  amendmentKeyHash: Uint8Array;
  salt32: Uint8Array;
}): Uint8Array {
  return sha3_256(
    concatBytes(
      te.encode("fort:bounty:report:v1:"),
      u64Le(args.chainBinding),
      args.contentCommitment,
      args.payeeCommitment,
      args.amendmentKeyHash,
      args.salt32
    )
  );
}

/** Computes exact WebAuthn action digest for `triage_decision` (`[M-3]`). */
export function computeTriageActionDigestHex(args: {
  reportId: string;
  status: string;
  severity: string;
  rewardFort: number;
}): string {
  const pre = `triage:${args.reportId}:${args.status.trim().toLowerCase()}:${args.severity.trim().toLowerCase()}:${args.rewardFort}`;
  return bytesToHex(sha3_256(te.encode(pre)));
}

/** Computes exact WebAuthn action digest for `cutover_activate` (`[M-3]`). */
export function computeCutoverActionDigestHex(args: {
  cutoverId: string;
  bountyContract4134: string;
  mainnetImportTxHash: string;
  mainnetFinalizeTxHash: string;
}): string {
  const pre = `cutover:${args.cutoverId}:${args.bountyContract4134}:${args.mainnetImportTxHash}:${args.mainnetFinalizeTxHash}`;
  return bytesToHex(sha3_256(te.encode(pre)));
}

/** Computes exact on-chain `tipHash` (`Core [M-1]` + Admin WebAuthn `schedule_tip` action digest `[M-3]`). */
export function computeTipHashHex(args: {
  chainId: number | bigint;
  genesisHashHex: string;
  contractAddress: string;
  reportCommitmentOrZeroHex: string;
  recipientCommitmentHex: string;
  bucketId: number;
  amountFort: number;
  tipNonce: number | bigint;
  recipientName: string;
  reason: string;
  rationaleUrl: string;
  rationaleHashHex: string;
}): string {
  const decodedContract = bech32m.decode(
    args.contractAddress.trim().toLowerCase() as `fort1${string}`,
    128
  );
  const contract32 = new Uint8Array(bech32m.fromWords(decodedContract.words));
  const effName = args.recipientName.trim() || "anonymous researcher";
  const amountWei = BigInt(args.amountFort) * ONE_FORT_WEI;
  const digest = sha3_256(
    concatBytes(
      te.encode("fort:bounty:tip:v1:"),
      u64Le(args.chainId),
      hexToBytes(args.genesisHashHex),
      contract32,
      hexToBytes(args.reportCommitmentOrZeroHex),
      hexToBytes(args.recipientCommitmentHex),
      new Uint8Array([args.bucketId & 0xff]),
      u128Le(amountWei),
      u64Le(args.tipNonce),
      sha3_256(te.encode(effName)),
      sha3_256(te.encode(args.reason.trim())),
      sha3_256(te.encode(args.rationaleUrl.trim())),
      hexToBytes(args.rationaleHashHex)
    )
  );
  return bytesToHex(digest);
}

/**
 * Recomputes `contentCommitment` and `reportCommitment` locally in-browser using `@noble/hashes/sha3`
 * against a disclosed public submission's reveal opening fields.
 */
export function verifyDisclosedSubmissionCommitment(sub: {
  finding?: string;
  content_salt?: string | null;
  content_commitment?: string | null;
  encrypted_blob_hash?: string | null;
  payee_commitment?: string | null;
  amendment_key_hash?: string | null;
  salt?: string | null;
  chain_binding: number;
  report_commitment: string;
}): {
  valid: boolean;
  recomputedContentCommitment?: string;
  recomputedReportCommitment?: string;
  reason?: string;
} {
  try {
    if (
      !sub.finding ||
      !sub.content_salt ||
      !sub.content_commitment ||
      !sub.encrypted_blob_hash ||
      !sub.payee_commitment ||
      !sub.amendment_key_hash ||
      !sub.salt
    ) {
      return { valid: false, reason: "Missing commitment opening reveal fields" };
    }
    const contentSalt = hexToBytes(sub.content_salt);
    const blobHash = hexToBytes(sub.encrypted_blob_hash);
    const recomputedCC = computeContentCommitment(sub.finding, contentSalt, blobHash);
    const recomputedCCHex = `0x${bytesToHex(recomputedCC)}`;
    const expectedCCHex = `0x${bytesToHex(hexToBytes(sub.content_commitment))}`;
    if (recomputedCCHex !== expectedCCHex) {
      return {
        valid: false,
        recomputedContentCommitment: recomputedCCHex,
        reason: "Recomputed contentCommitment does not match published content_commitment",
      };
    }

    const recomputedRC = computeReportCommitment({
      chainBinding: sub.chain_binding,
      contentCommitment: recomputedCC,
      payeeCommitment: hexToBytes(sub.payee_commitment),
      amendmentKeyHash: hexToBytes(sub.amendment_key_hash),
      salt32: hexToBytes(sub.salt),
    });
    const recomputedRCHex = `0x${bytesToHex(recomputedRC)}`;
    const expectedRCHex = `0x${bytesToHex(hexToBytes(sub.report_commitment))}`;
    if (recomputedRCHex !== expectedRCHex) {
      return {
        valid: false,
        recomputedContentCommitment: recomputedCCHex,
        recomputedReportCommitment: recomputedRCHex,
        reason: "Recomputed reportCommitment does not match anchored report_commitment",
      };
    }

    return {
      valid: true,
      recomputedContentCommitment: recomputedCCHex,
      recomputedReportCommitment: recomputedRCHex,
    };
  } catch (e: unknown) {
    return {
      valid: false,
      reason: e instanceof Error ? e.message : "Local hash verification failed",
    };
  }
}

// ============================================================================
// Hybrid Post-Quantum Client-Side Encryption (`ML-KEM-1024 + X25519 + HKDF-SHA3-256 + AES-256-GCM`)
// ============================================================================

export async function encryptPqV1(
  triageKey: PqTriagePublicKey,
  plaintext: Uint8Array
): Promise<PqEnvelope> {
  const ekBytes = hexToBytes(triageKey.mlkem1024_ek_hex);
  const peerX25519Pk = hexToBytes(triageKey.x25519_pk_hex);
  if (ekBytes.length !== 1568) {
    throw new Error(`Invalid ML-KEM-1024 encapsulation key length (${ekBytes.length})`);
  }
  if (peerX25519Pk.length !== 32) {
    throw new Error(`Invalid X25519 public key length (${peerX25519Pk.length})`);
  }

  // 1. ML-KEM-1024 encapsulation (NIST FIPS 203)
  const { cipherText: mlkemCt, sharedSecret: ssMlkem } = ml_kem1024.encapsulate(ekBytes);

  // 2. Ephemeral X25519 ECDH
  const ephSk = x25519.utils.randomPrivateKey();
  const ephPk = x25519.getPublicKey(ephSk);
  const ssX25519 = x25519.getSharedSecret(ephSk, peerX25519Pk);
  if (ssX25519.every((b) => b === 0)) {
    throw new Error("X25519 shared secret is all zeros");
  }

  // 3. Transcript-bound HKDF-SHA3-256
  const ikm = concatBytes(ssMlkem, ssX25519);
  const salt = sha3_256(
    concatBytes(
      te.encode("fort:bounty:pq-v1:salt:"),
      te.encode(triageKey.kid),
      new Uint8Array([0]),
      ekBytes,
      peerX25519Pk,
      mlkemCt,
      ephPk
    )
  );
  const aesKeyBytes = hkdf(sha3_256, ikm, salt, te.encode("fort:bounty:pq-v1:aes256gcm-key"), 32);

  // 4. AES-256-GCM with AAD bound to kid + KEM ciphertexts
  const mlkemCtHex = bytesToHex(mlkemCt);
  const x25519EpkHex = bytesToHex(ephPk);
  const nonce = randomBytes(12);
  const aad = te.encode(`fort:bounty:pq-v1:aad:${triageKey.kid}:${mlkemCtHex}:${x25519EpkHex}`);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    aesKeyBytes as BufferSource,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    cryptoKey,
    plaintext as BufferSource
  );

  // Zeroize ephemeral secrets
  ephSk.fill(0);
  ikm.fill(0);
  aesKeyBytes.fill(0);

  return {
    version: PQ_ENVELOPE_VERSION,
    kid: triageKey.kid,
    mlkem_ct_hex: mlkemCtHex,
    x25519_epk_hex: x25519EpkHex,
    nonce_hex: bytesToHex(nonce),
    ciphertext_b64: bytesToBase64(new Uint8Array(ctBuf)),
  };
}

/** Client-side decryption helper for tests / local verification using a secret keypair. */
export async function decryptPqV1ForTest(args: {
  kid: string;
  mlkemEk: Uint8Array;
  mlkemSk: Uint8Array;
  x25519Pk: Uint8Array;
  x25519Sk: Uint8Array;
  envelope: PqEnvelope;
}): Promise<Uint8Array> {
  const { envelope } = args;
  const mlkemCt = hexToBytes(envelope.mlkem_ct_hex);
  const ephPk = hexToBytes(envelope.x25519_epk_hex);
  const nonce = hexToBytes(envelope.nonce_hex);
  const ct = base64ToBytes(envelope.ciphertext_b64);

  const ssMlkem = ml_kem1024.decapsulate(mlkemCt, args.mlkemSk);
  const ssX25519 = x25519.getSharedSecret(args.x25519Sk, ephPk);
  const ikm = concatBytes(ssMlkem, ssX25519);
  const salt = sha3_256(
    concatBytes(
      te.encode("fort:bounty:pq-v1:salt:"),
      te.encode(args.kid),
      new Uint8Array([0]),
      args.mlkemEk,
      args.x25519Pk,
      mlkemCt,
      ephPk
    )
  );
  const aesKeyBytes = hkdf(sha3_256, ikm, salt, te.encode("fort:bounty:pq-v1:aes256gcm-key"), 32);
  const aad = te.encode(
    `fort:bounty:pq-v1:aad:${args.kid}:${envelope.mlkem_ct_hex}:${envelope.x25519_epk_hex}`
  );
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    aesKeyBytes as BufferSource,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    cryptoKey,
    ct as BufferSource
  );
  return new Uint8Array(ptBuf);
}

// ============================================================================
// Researcher ML-DSA-65 Amendment Keypair & Signature Verification
// ============================================================================

export interface AmendmentKeypair {
  seedHex: string;
  publicKeyHex: string;
  amendmentKeyHashHex: string;
}

export function generateAmendmentKeypair(seed32?: Uint8Array): AmendmentKeypair {
  const seed = seed32 ?? randomBytes(32);
  if (seed.length !== 32) throw new Error("ML-DSA-65 seed must be 32 bytes");
  const { publicKey } = ml_dsa65.keygen(seed);
  const hash = computeAmendmentKeyHash(publicKey);
  return {
    seedHex: bytesToHex(seed),
    publicKeyHex: bytesToHex(publicKey),
    amendmentKeyHashHex: bytesToHex(hash),
  };
}

export function signPayoutAmendment(args: {
  amendmentSeedHex: string;
  reportId: string;
  reportCommitmentHex: string;
  newPayeeCommitmentHex: string;
  amendmentNonce: number;
}): { publicKeyHex: string; signatureHex: string } {
  const seed = hexToBytes(args.amendmentSeedHex);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const msg = te.encode(
    `fort:bounty:amend:v1:${args.reportId}:${args.reportCommitmentHex}:${args.newPayeeCommitmentHex}:${args.amendmentNonce}`
  );
  const sig = ml_dsa65.sign(secretKey, msg);
  return {
    publicKeyHex: bytesToHex(publicKey),
    signatureHex: bytesToHex(sig),
  };
}

/** Independently verifies `/.well-known/bounty-keys` ML-DSA-65 signature & rotation chain in-browser! */
export function verifyWellKnownBountyKeys(doc: WellKnownBountyKeys): {
  valid: boolean;
  reason?: string;
  verifiedRotations: number;
} {
  try {
    const pk = hexToBytes(doc.signature.pubkey_hex);
    const sig = hexToBytes(doc.signature.signature_hex);
    const msg = concatBytes(te.encode("fort:bounty:keys:v1:"), te.encode(doc.canonical_document));
    if (!ml_dsa65.verify(pk, msg, sig)) {
      return { valid: false, reason: "Top-level ML-DSA-65 signature verification failed", verifiedRotations: 0 };
    }
    const parsed = JSON.parse(doc.canonical_document);
    const activePkHex: string = parsed?.backend_signing?.active?.pubkey_hex ?? "";
    if (activePkHex.toLowerCase() !== doc.signature.pubkey_hex.toLowerCase()) {
      return { valid: false, reason: "Active signing key mismatch", verifiedRotations: 0 };
    }

    // Verify PQ active key fingerprint matches SHA3-256("fort:bounty:pq-key-fp:v1:" || ek || x25519_pk)
    const activePq = parsed?.triage_encryption?.active;
    if (activePq) {
      const fpComputed = bytesToHex(
        sha3_256(
          concatBytes(
            te.encode("fort:bounty:pq-key-fp:v1:"),
            hexToBytes(activePq.mlkem1024_ek_hex),
            hexToBytes(activePq.x25519_pk_hex)
          )
        )
      );
      if (fpComputed !== activePq.fingerprint) {
        return { valid: false, reason: "PQ triage key fingerprint mismatch", verifiedRotations: 0 };
      }
    }

    const keysByKid = new Map<string, Uint8Array>();
    for (const k of parsed?.backend_signing?.keys ?? []) {
      keysByKid.set(k.kid, hexToBytes(k.pubkey_hex));
    }

    let verifiedRotations = 0;
    for (const rot of parsed?.backend_signing?.rotation_attestations ?? []) {
      const fromPk = keysByKid.get(rot.from_kid);
      const toPk = keysByKid.get(rot.to_kid);
      if (!fromPk || !toPk) {
        return { valid: false, reason: `Missing key for rotation ${rot.from_kid} -> ${rot.to_kid}`, verifiedRotations };
      }
      const stmt = te.encode(rot.statement);
      if (!ml_dsa65.verify(fromPk, stmt, hexToBytes(rot.from_key_signature_hex))) {
        return { valid: false, reason: `Invalid from-key cross-signature for ${rot.from_kid}`, verifiedRotations };
      }
      if (!ml_dsa65.verify(toPk, stmt, hexToBytes(rot.to_key_countersignature_hex))) {
        return { valid: false, reason: `Invalid to-key countersignature for ${rot.to_kid}`, verifiedRotations };
      }
      verifiedRotations += 1;
    }

    return { valid: true, verifiedRotations };
  } catch (e: unknown) {
    return {
      valid: false,
      reason: e instanceof Error ? e.message : "Verification error",
      verifiedRotations: 0,
    };
  }
}
