import React, { useCallback, useEffect, useMemo, useState } from "react";
import { CheckCircle2, Download, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { sha3_256 } from "@noble/hashes/sha3";
import { bountyApi } from "../api/client";
import type { AuthMeResponse, ProgramConfig, WellKnownBountyKeys } from "../api/types";
import { HoneypotConnectCard } from "../components/HoneypotConnectCard";
import { MarkdownEditor } from "../components/MarkdownEditor";
import {
  bytesToHex,
  computeContentCommitment,
  computeReportCommitment,
  computeTag40PayeeCommitment,
  encryptPqV1,
  generateAmendmentKeypair,
  MAX_FINDING_BYTES,
  randomBytes,
  verifyWellKnownBountyKeys,
  type AmendmentKeypair,
} from "../crypto/pqBounty";
import { verifyBountyMainnetTag40 } from "../crypto/tag40";
import { honeypotWallet } from "../wallet/honeypot";

interface SubmitPageProps {
  config: ProgramConfig | null;
  me: AuthMeResponse | null;
}

function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const SubmitPage: React.FC<SubmitPageProps> = ({ config, me }) => {
  const [keysDoc, setKeysDoc] = useState<WellKnownBountyKeys | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);

  const [title, setTitle] = useState("");
  const [reportedSeverity, setReportedSeverity] = useState("high");
  const [component, setComponent] = useState("");
  const [version, setVersion] = useState("v0.9.5");
  const [finding, setFinding] = useState("");
  const [payoutTag40, setPayoutTag40] = useState(() => honeypotWallet.session?.bountyTag40 ?? "");
  const [amendmentKey, setAmendmentKey] = useState<AmendmentKeypair | null>(null);
  const [contentSaltHex, setContentSaltHex] = useState(() => bytesToHex(randomBytes(32)));
  const [payeeSaltHex, setPayeeSaltHex] = useState(() => bytesToHex(randomBytes(32)));
  const [reportSaltHex, setReportSaltHex] = useState(() => bytesToHex(randomBytes(32)));

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<Record<string, unknown> | null>(null);
  const [backupBundle, setBackupBundle] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    void bountyApi
      .getWellKnownKeys()
      .then((doc) => {
        const res = verifyWellKnownBountyKeys(doc);
        if (!res.valid) {
          setKeyError(`Key verification failed: ${res.reason}`);
        } else {
          setKeysDoc(doc);
        }
      })
      .catch((e: unknown) => {
        setKeyError(e instanceof Error ? e.message : "Failed to load encryption key");
      });
  }, []);

  const handleTagReady = useCallback((tag40: string) => {
    setPayoutTag40(tag40);
  }, []);

  const findingByteLen = useMemo(() => new TextEncoder().encode(finding).length, [finding]);
  const overLimit = findingByteLen > MAX_FINDING_BYTES;

  const tagValidation = useMemo(() => {
    const trimmed = payoutTag40.trim();
    if (!trimmed) {
      return { valid: false as const, error: null as string | null };
    }
    try {
      const verified = verifyBountyMainnetTag40(trimmed);
      return { valid: true as const, canonical: verified.canonical, error: null as string | null };
    } catch (e: unknown) {
      return {
        valid: false as const,
        error: e instanceof Error ? e.message : "Invalid Mainnet ft1... payout tag",
      };
    }
  }, [payoutTag40]);

  const handleGenerateKeys = () => {
    setAmendmentKey(generateAmendmentKeypair());
    setContentSaltHex(bytesToHex(randomBytes(32)));
    setPayeeSaltHex(bytesToHex(randomBytes(32)));
    setReportSaltHex(bytesToHex(randomBytes(32)));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!me || me.session.role !== "researcher") {
      setError("Sign in with a researcher passkey first.");
      return;
    }
    if (!keysDoc) {
      setError("Encryption key is still loading.");
      return;
    }
    if (!payoutTag40.trim()) {
      setError("Connect your Honeypot wallet to provide a Mainnet ft1... bounty payout tag.");
      return;
    }
    if (!tagValidation.valid) {
      setError(tagValidation.error || "Invalid Mainnet ft1... payout tag.");
      return;
    }
    if (!finding.trim() || overLimit) {
      setError(`Report text must be between 1 and ${MAX_FINDING_BYTES} bytes.`);
      return;
    }

    setSubmitting(true);
    try {
      const kp = amendmentKey ?? generateAmendmentKeypair();
      if (!amendmentKey) setAmendmentKey(kp);

      const contentSalt = Uint8Array.from(
        contentSaltHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
      );
      const payeeSalt = Uint8Array.from(
        payeeSaltHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
      );
      const reportSalt = Uint8Array.from(
        reportSaltHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
      );
      const amendHashBytes = Uint8Array.from(
        kp.amendmentKeyHashHex.match(/.{2}/g)!.map((h) => parseInt(h, 16))
      );

      const {
        commitment: payeeCommitment,
        canonicalTag40,
        rawTag32,
      } = computeTag40PayeeCommitment(payoutTag40, payeeSalt);

      const plaintextPayload = new TextEncoder().encode(
        JSON.stringify({
          title: title.trim() || "Untitled security report",
          reported_severity: reportedSeverity,
          component: component.trim(),
          version: version.trim(),
          finding,
          content_salt: contentSaltHex,
          payout_tag40: canonicalTag40,
          payout_raw_tag32_hex: bytesToHex(rawTag32),
          payee_salt_hex: payeeSaltHex,
          payee_commitment: bytesToHex(payeeCommitment),
          amendment_key_hash: kp.amendmentKeyHashHex,
          submitted_client_ts: Date.now(),
        })
      );
      const pqEnv = await encryptPqV1(
        keysDoc.keys_document.triage_encryption.active,
        plaintextPayload
      );
      const canonicalBlobBytes = new TextEncoder().encode(JSON.stringify(pqEnv));
      const encryptedBlobSha3 = sha3_256(canonicalBlobBytes);
      const contentCommitment = computeContentCommitment(finding, contentSalt, encryptedBlobSha3);

      const chainBinding = config?.chain_binding ?? 0;
      const reportCommitment = computeReportCommitment({
        chainBinding,
        contentCommitment,
        payeeCommitment,
        amendmentKeyHash: amendHashBytes,
        salt32: reportSalt,
      });

      const resp = await bountyApi.submitReport({
        encrypted_report: pqEnv,
        content_commitment: bytesToHex(contentCommitment),
        payee_commitment: bytesToHex(payeeCommitment),
        amendment_key_hash: kp.amendmentKeyHashHex,
        salt: reportSaltHex,
        report_commitment: bytesToHex(reportCommitment),
        platform_version: version.trim() || undefined,
      });

      const backup = {
        schema: "fort-bounty-researcher-local-secrets-v1",
        warning:
          "Keep offline and private. Needed to claim your payout on Mainnet 4134 or update your payout tag.",
        report_id: resp.report_id,
        phase: resp.phase,
        chain_binding: resp.chain_binding,
        report_commitment: resp.report_commitment,
        content_commitment: bytesToHex(contentCommitment),
        payee_commitment: bytesToHex(payeeCommitment),
        content_salt: contentSaltHex,
        payee_salt_hex: payeeSaltHex,
        report_salt: reportSaltHex,
        payout_tag40: canonicalTag40,
        payout_raw_tag32_hex: bytesToHex(rawTag32),
        amendment_mldsa65_seed_hex: kp.seedHex,
        amendment_mldsa65_pubkey_hex: kp.publicKeyHex,
        amendment_key_hash: kp.amendmentKeyHashHex,
      };
      const receiptWithClaimMeta = {
        ...(typeof resp.receipt === "object" && resp.receipt !== null
          ? (resp.receipt as Record<string, unknown>)
          : {}),
        local_claim_metadata: {
          payout_tag40: canonicalTag40,
          payee_salt_hex: payeeSaltHex,
          payee_commitment: bytesToHex(payeeCommitment),
        },
      };
      setBackupBundle(backup);
      setReceipt({ ...resp, receipt: receiptWithClaimMeta });
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to encrypt or submit report");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ph-no-capture mx-auto max-w-3xl space-y-5">
      <div className="fs-card p-5 sm:p-6">
        <h1 className="text-[20px] font-bold tracking-tight text-[#111113] dark:text-white">
          Submit a vulnerability report
        </h1>
        <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
          Your report is encrypted in your browser before upload. Plaintext uploads are rejected.
        </p>

        {!me && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#F5D08A] bg-[#FFFBEB] p-3 text-[12.5px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
            <span>Sign in with a passkey to submit. No email or identity check required.</span>
            <a href="/auth" className="fs-btn-primary h-[32px] px-3 text-[12px]">
              Sign in
            </a>
          </div>
        )}

        {keyError && (
          <div className="mt-4 rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B]">
            {keyError}
          </div>
        )}

        {receipt && backupBundle ? (
          <div className="mt-5 space-y-4">
            <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-4 text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                Report submitted ({String(receipt.report_id)})
              </div>
              <p className="mt-1 text-[12.5px]">
                Save both files now. Your local secrets file holds your payout salt and amendment
                key for claiming on Mainnet from Honeypot.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    downloadJson(`bounty-secrets-${String(receipt.report_id)}.json`, backupBundle)
                  }
                  className="fs-btn-emerald"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download local secrets
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadJson(`bounty-receipt-${String(receipt.report_id)}.json`, receipt.receipt)
                  }
                  className="fs-btn-secondary"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download signed receipt
                </button>
                <a href="/dashboard" className="fs-btn-primary">
                  Go to dashboard
                </a>
              </div>
            </div>
            <div className="ph-no-capture rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 font-mono text-[11.5px] dark:border-[#262932] dark:bg-[#101216]">
              <div>report_id: {String(receipt.report_id)}</div>
              <div className="break-all">report_commitment: {String(receipt.report_commitment)}</div>
              <div className="break-all">anchor_id: {String(receipt.anchor_id)}</div>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="ph-no-capture mt-5 space-y-4">
            <HoneypotConnectCard compact onTag40Ready={handleTagReady} />

            <div>
              <label className="fs-label mb-1.5 block">Mainnet bounty payout tag (ft1...)</label>
              <input
                value={payoutTag40}
                onChange={(e) => setPayoutTag40(e.target.value)}
                required
                placeholder="Connect Honeypot above to fill your 65-char Mainnet ft1... tag"
                className="fs-input ph-no-capture font-mono text-[12px]"
              />
              {tagValidation.error ? (
                <p className="mt-1 text-[11.5px] text-[#991B1B] dark:text-[#FCA5A5]">
                  {tagValidation.error}
                </p>
              ) : tagValidation.valid ? (
                <p className="mt-1 text-[11.5px] text-[#157347] dark:text-[#6EE7B7]">
                  Checksum verified for Mainnet FortitudeBugBountyProxy (Chain 4134). Committed as a
                  salted hash.
                </p>
              ) : (
                <p className="mt-1 text-[11.5px] text-[#71717A]">
                  Required. Connect Honeypot to retrieve your contract-bound ft1... payout tag.
                </p>
              )}
            </div>

            <div>
              <label className="fs-label mb-1.5 block">Title</label>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Short summary of the bug"
                maxLength={160}
                className="fs-input ph-no-capture"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="fs-label mb-1.5 block">Severity</label>
                <select
                  value={reportedSeverity}
                  onChange={(e) => setReportedSeverity(e.target.value)}
                  className="fs-input ph-no-capture"
                >
                  <option value="critical">Critical (2,500 to 5,000 FORT)</option>
                  <option value="high">High (800 to 2,000 FORT)</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="informational">Informational</option>
                </select>
              </div>
              <div>
                <label className="fs-label mb-1.5 block">Component</label>
                <input
                  value={component}
                  onChange={(e) => setComponent(e.target.value)}
                  placeholder="fort-node, fort-vm, Honeypot"
                  maxLength={160}
                  className="fs-input ph-no-capture"
                />
              </div>
              <div>
                <label className="fs-label mb-1.5 block">Platform version</label>
                <input
                  value={version}
                  onChange={(e) => setVersion(e.target.value)}
                  placeholder="v0.9.5"
                  maxLength={32}
                  pattern="[A-Za-z0-9._+-]*"
                  className="fs-input ph-no-capture font-mono"
                />
                <p className="mt-1 text-[10.5px] text-[#71717A]">
                  Shown publicly beside your hash.
                </p>
              </div>
            </div>

            <MarkdownEditor
              value={finding}
              onChange={setFinding}
              maxBytes={MAX_FINDING_BYTES}
              placeholder="Describe the root cause, impact, and steps to reproduce."
            />

            <details className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
              <summary className="flex cursor-pointer items-center justify-between text-[12.5px] font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                  Local payout amendment key and salts
                </span>
                <span className="text-[11px] text-[#71717A]">Generated automatically on submit</span>
              </summary>
              <div className="mt-3 space-y-2">
                <button
                  type="button"
                  onClick={handleGenerateKeys}
                  className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                >
                  {amendmentKey ? "Regenerate keys" : "Generate keys now"}
                </button>
                {amendmentKey && (
                  <div className="ph-no-capture space-y-1 break-all font-mono text-[11px] text-[#52525B] dark:text-[#9CA3AF]">
                    <div>amendmentKeyHash: {amendmentKey.amendmentKeyHashHex}</div>
                    <div>contentSalt: {contentSaltHex}</div>
                    <div>payeeSalt: {payeeSaltHex}</div>
                  </div>
                )}
              </div>
            </details>

            <p className="text-[12px] leading-relaxed text-[#71717A]">
              Automated pre-triage note: technical report fields (without your payout tag, salts, or
              account details) may be summarized in memory by automated pre-triage. Final triage and
              payout decisions are always made by a human reviewer at Grexie Treasury.
            </p>

            {error && (
              <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex items-center gap-1.5 text-[12px] text-[#157347] dark:text-[#6EE7B7]">
                <ShieldCheck className="h-4 w-4" />
                {keysDoc
                  ? `Encrypting with ${keysDoc.keys_document.triage_encryption.active.kid}`
                  : "Verifying encryption key..."}
              </div>
              <button
                type="submit"
                disabled={
                  submitting || !keysDoc || !me || overLimit || !finding.trim() || !tagValidation.valid
                }
                className="fs-btn-primary h-[38px] px-5 text-[13px]"
              >
                <Lock className="h-3.5 w-3.5" />
                {submitting ? "Encrypting and submitting..." : "Encrypt and submit"}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
