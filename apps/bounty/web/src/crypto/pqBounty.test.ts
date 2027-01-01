import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import {
  bytesToHex,
  computeContentCommitment,
  computePayeeCommitment,
  computeReportCommitment,
  computeTag40PayeeCommitment,
  decryptPqV1ForTest,
  encryptPqV1,
  generateAmendmentKeypair,
  MAX_FINDING_BYTES,
  signPayoutAmendment,
  validateFip119RationaleUrl,
  verifyDisclosedSubmissionCommitment,
  verifyWellKnownBountyKeys,
} from "./pqBounty";
import type { PqTriagePublicKey, WellKnownBountyKeys } from "../api/types";
import {
  decodeAndVerifyTag40,
  formatTag40,
  MAINNET_BOUNTY_PROXY,
  MAINNET_CHAIN_ID,
} from "./tag40";

describe("Fortitude Bounty Client-Side Post-Quantum Cryptography (FIP-120)", () => {
  it("encrypts and decrypts hybrid ML-KEM-1024 + X25519 + HKDF-SHA3-256 + AES-256-GCM", async () => {
    const kem = ml_kem1024.keygen();
    const xSk = x25519.utils.randomPrivateKey();
    const xPk = x25519.getPublicKey(xSk);
    const te = new TextEncoder();

    const fp = bytesToHex(
      sha3_256(new Uint8Array([...te.encode("fort:bounty:pq-key-fp:v1:"), ...kem.publicKey, ...xPk]))
    );
    const pubKey: PqTriagePublicKey = {
      kid: "pq-test-v1",
      status: "active",
      suite: "fort-bounty-pq-v1",
      mlkem1024_ek_hex: bytesToHex(kem.publicKey),
      x25519_pk_hex: bytesToHex(xPk),
      fingerprint: fp,
      created_at: "2027-01-01T00:00:00Z",
    };

    const plaintext = te.encode("Confidential zero-day PoC for Fortitude L1");
    const env = await encryptPqV1(pubKey, plaintext);
    expect(env.version).toBe("fort-bounty-pq-v1");
    expect(env.mlkem_ct_hex.length).toBe(1568 * 2);
    expect(env.x25519_epk_hex.length).toBe(64);
    expect(env.nonce_hex.length).toBe(24);

    const recovered = await decryptPqV1ForTest({
      kid: pubKey.kid,
      mlkemEk: kem.publicKey,
      mlkemSk: kem.secretKey,
      x25519Pk: xPk,
      x25519Sk: xSk,
      envelope: env,
    });
    expect(new TextDecoder().decode(recovered)).toBe("Confidential zero-day PoC for Fortitude L1");
  });

  it("enforces 128 KiB finding cap and computes exact on-chain FIP-120 commitments", () => {
    const salt = new Uint8Array(32).fill(0x11);
    const blobHash = sha3_256(new TextEncoder().encode("{}"));
    const overLimit = "a".repeat(MAX_FINDING_BYTES + 1);
    expect(MAX_FINDING_BYTES).toBe(131_072);
    expect(() => computeContentCommitment(overLimit, salt, blobHash)).toThrow(/128 KiB/);

    const exactLimit = "a".repeat(MAX_FINDING_BYTES);
    const cc = computeContentCommitment(exactLimit, salt, blobHash);
    expect(cc.length).toBe(32);

    // Exact FortitudeBugBountyPayout.for parity:
    // contentCommitment = sha3("fort:bounty:content:v1:" || finding || contentSalt || encryptedBlobHash)
    const expectedCc = sha3_256(
      new Uint8Array([
        ...new TextEncoder().encode("fort:bounty:content:v1:"),
        ...new TextEncoder().encode(exactLimit),
        ...salt,
        ...blobHash,
      ])
    );
    expect(bytesToHex(cc)).toBe(bytesToHex(expectedCc));

    const pc = computePayeeCommitment("fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8", salt);
    expect(pc.length).toBe(32);

    // Exact FortitudeBugBountyPayout.for parity: amendmentKeyHash = sha3(pk) with NO prefix!
    const amend = generateAmendmentKeypair(new Uint8Array(32).fill(0x22));
    const pkBytes = Uint8Array.from(
      amend.publicKeyHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
    );
    expect(amend.amendmentKeyHashHex).toBe(bytesToHex(sha3_256(pkBytes)));

    const amendHash = new Uint8Array(32).fill(0x33);
    const rc = computeReportCommitment({
      chainBinding: 0,
      contentCommitment: cc,
      payeeCommitment: pc,
      amendmentKeyHash: amendHash,
      salt32: salt,
    });
    expect(rc.length).toBe(32);
    expect(amend.publicKeyHex.length).toBe(1952 * 2);
  });

  it("signs and verifies ML-DSA-65 payout amendments", () => {
    const seed = new Uint8Array(32).fill(0x44);
    const kp = generateAmendmentKeypair(seed);
    const signed = signPayoutAmendment({
      amendmentSeedHex: kp.seedHex,
      reportId: "brpt_1",
      reportCommitmentHex: "aa".repeat(32),
      newPayeeCommitmentHex: "bb".repeat(32),
      amendmentNonce: 1,
    });
    const { publicKey } = ml_dsa65.keygen(seed);
    const msg = new TextEncoder().encode(
      `fort:bounty:amend:v1:brpt_1:${"aa".repeat(32)}:${"bb".repeat(32)}:1`
    );
    const sigBytes = Uint8Array.from(
      signed.signatureHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
    );
    expect(ml_dsa65.verify(publicKey, msg, sigBytes)).toBe(true);
  });

  it("verifies signed /.well-known/bounty-keys documents and rejects tampering", () => {
    const te = new TextEncoder();
    const sigSeed = new Uint8Array(32).fill(0x55);
    const sigKp = ml_dsa65.keygen(sigSeed);
    const kem = ml_kem1024.keygen();
    const xPk = x25519.getPublicKey(x25519.utils.randomPrivateKey());
    const pqFp = bytesToHex(
      sha3_256(new Uint8Array([...te.encode("fort:bounty:pq-key-fp:v1:"), ...kem.publicKey, ...xPk]))
    );
    const sigFp = bytesToHex(
      sha3_256(new Uint8Array([...te.encode("fort:bounty:mldsa65-fp:v1:"), ...sigKp.publicKey]))
    );
    const keysDocument = {
      schema: "fort-bounty-keys-v1",
      domain: "bounty.fortitude.grexie.com",
      unified_across: ["mainnet-4134", "maranaia-4314"],
      triage_encryption: {
        active: {
          kid: "pq-v1",
          status: "active" as const,
          suite: "fort-bounty-pq-v1",
          mlkem1024_ek_hex: bytesToHex(kem.publicKey),
          x25519_pk_hex: bytesToHex(xPk),
          fingerprint: pqFp,
          created_at: "2027-01-01T00:00:00Z",
        },
        keys: [],
        suite: "fort-bounty-pq-v1",
        kdf: "HKDF-SHA3-256",
        aead: "AES-256-GCM",
        plaintext_uploads_accepted: false,
      },
      pgp: { enabled: false, fingerprint: null, public_key_armor: null },
      backend_signing: {
        active: {
          kid: "sig-v1",
          status: "active" as const,
          alg: "ml-dsa-65",
          pubkey_hex: bytesToHex(sigKp.publicKey),
          fingerprint: sigFp,
          created_at: "2027-01-01T00:00:00Z",
        },
        keys: [
          {
            kid: "sig-v1",
            status: "active" as const,
            alg: "ml-dsa-65",
            pubkey_hex: bytesToHex(sigKp.publicKey),
            fingerprint: sigFp,
            created_at: "2027-01-01T00:00:00Z",
          },
        ],
        rotation_attestations: [],
      },
    };
    const canonical = JSON.stringify(keysDocument);
    const sig = ml_dsa65.sign(
      sigKp.secretKey,
      new Uint8Array([...te.encode("fort:bounty:keys:v1:"), ...te.encode(canonical)])
    );
    const doc: WellKnownBountyKeys = {
      keys_document: keysDocument,
      canonical_document: canonical,
      signature: {
        alg: "ml-dsa-65",
        kid: "sig-v1",
        fingerprint: sigFp,
        domain: "fort:bounty:keys:v1:",
        pubkey_hex: bytesToHex(sigKp.publicKey),
        signature_hex: bytesToHex(sig),
      },
    };

    expect(verifyWellKnownBountyKeys(doc).valid).toBe(true);

    // Tampered document MUST fail
    const tampered = { ...doc, canonical_document: canonical.replace("pq-v1", "pq-evil") };
    expect(verifyWellKnownBountyKeys(tampered).valid).toBe(false);
  });

  it("enforces strict FIP-119 commit-pinned GitHub rationale URLs", () => {
    expect(
      validateFip119RationaleUrl(
        "https://github.com/grexie/fortitude/blob/0123456789abcdef0123456789abcdef01234567/docs/tip.md"
      )
    ).toBe(true);
    expect(
      validateFip119RationaleUrl("https://github.com/grexie/fortitude/blob/main/docs/tip.md")
    ).toBe(false);
    expect(validateFip119RationaleUrl("https://example.com/tip.md")).toBe(false);
  });

  it("recomputes and verifies disclosed submission contentCommitment and reportCommitment locally", () => {
    const contentSalt = new Uint8Array(32).fill(0x21);
    const payeeSalt = new Uint8Array(32).fill(0x22);
    const reportSalt = new Uint8Array(32).fill(0x23);
    const finding = "Consensus fork on crafted V18 frame";
    const blobBytes = new TextEncoder().encode('{"version":"fort-bounty-pq-v1"}');
    const blobSha3 = sha3_256(blobBytes);
    const cc = computeContentCommitment(finding, contentSalt, blobSha3);
    const pc = computePayeeCommitment(
      "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8",
      payeeSalt
    );
    const amendHash = new Uint8Array(32).fill(0x24);
    const rc = computeReportCommitment({
      chainBinding: 0,
      contentCommitment: cc,
      payeeCommitment: pc,
      amendmentKeyHash: amendHash,
      salt32: reportSalt,
    });

    const ok = verifyDisclosedSubmissionCommitment({
      finding,
      content_salt: `0x${bytesToHex(contentSalt)}`,
      content_commitment: `0x${bytesToHex(cc)}`,
      encrypted_blob_hash: `0x${bytesToHex(blobSha3)}`,
      payee_commitment: `0x${bytesToHex(pc)}`,
      amendment_key_hash: `0x${bytesToHex(amendHash)}`,
      salt: `0x${bytesToHex(reportSalt)}`,
      chain_binding: 0,
      report_commitment: `0x${bytesToHex(rc)}`,
    });
    expect(ok.valid).toBe(true);
    expect(ok.recomputedReportCommitment).toBe(`0x${bytesToHex(rc)}`);

    // Tampered finding fails local hash verification!
    const bad = verifyDisclosedSubmissionCommitment({
      finding: "TAMPERED FINDING",
      content_salt: `0x${bytesToHex(contentSalt)}`,
      content_commitment: `0x${bytesToHex(cc)}`,
      encrypted_blob_hash: `0x${bytesToHex(blobSha3)}`,
      payee_commitment: `0x${bytesToHex(pc)}`,
      amendment_key_hash: `0x${bytesToHex(amendHash)}`,
      salt: `0x${bytesToHex(reportSalt)}`,
      chain_binding: 0,
      report_commitment: `0x${bytesToHex(rc)}`,
    });
    expect(bad.valid).toBe(false);
  });

  it("verifies Mainnet FortitudeBugBountyProxy ft1... tag40 and computes exact on-chain payeeCommitment", () => {
    const rawTag = new Uint8Array(32).fill(0x42);
    const payeeSalt = new Uint8Array(32).fill(0x77);
    const mainnetTag = formatTag40(rawTag, MAINNET_CHAIN_ID, MAINNET_BOUNTY_PROXY);
    expect(mainnetTag.length).toBe(65);
    expect(mainnetTag.startsWith("ft1")).toBe(true);

    const decoded = decodeAndVerifyTag40(mainnetTag, MAINNET_CHAIN_ID, MAINNET_BOUNTY_PROXY);
    expect(bytesToHex(decoded.rawTag32)).toBe(bytesToHex(rawTag));

    const res = computeTag40PayeeCommitment(mainnetTag, payeeSalt);
    const expected = sha3_256(
      new Uint8Array([
        ...new TextEncoder().encode("fort:bounty:payee:tag:v1:"),
        ...rawTag,
        ...payeeSalt,
      ])
    );
    expect(bytesToHex(res.commitment)).toBe(bytesToHex(expected));

    // Rejects fort1..., blank, wrong chain (4314), and wrong contract!
    expect(() => computeTag40PayeeCommitment("", payeeSalt)).toThrow();
    expect(() =>
      computeTag40PayeeCommitment(MAINNET_BOUNTY_PROXY, payeeSalt)
    ).toThrow();
    const maranaiaTag = formatTag40(rawTag, 4314, MAINNET_BOUNTY_PROXY);
    expect(() => computeTag40PayeeCommitment(maranaiaTag, payeeSalt)).toThrow();
    const wrongContractTag = formatTag40(
      rawTag,
      MAINNET_CHAIN_ID,
      "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
    );
    expect(() => computeTag40PayeeCommitment(wrongContractTag, payeeSalt)).toThrow();
  });
});
