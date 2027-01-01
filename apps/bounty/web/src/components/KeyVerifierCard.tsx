import React, { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, RefreshCw, ShieldAlert } from "lucide-react";
import { bountyApi } from "../api/client";
import type { WellKnownBountyKeys } from "../api/types";
import { verifyWellKnownBountyKeys } from "../crypto/pqBounty";

interface KeyVerifierCardProps {
  onKeysLoaded?: (keys: WellKnownBountyKeys) => void;
}

export const KeyVerifierCard: React.FC<KeyVerifierCardProps> = ({ onKeysLoaded }) => {
  const [doc, setDoc] = useState<WellKnownBountyKeys | null>(null);
  const [verifyState, setVerifyState] = useState<{
    valid: boolean;
    reason?: string;
    verifiedRotations: number;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAndVerify = async () => {
    setLoading(true);
    setError(null);
    try {
      const fetched = await bountyApi.getWellKnownKeys();
      const result = verifyWellKnownBountyKeys(fetched);
      setDoc(fetched);
      setVerifyState(result);
      if (result.valid && onKeysLoaded) {
        onKeysLoaded(fetched);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load encryption keys");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAndVerify();
  }, []);

  const activePq = doc?.keys_document.triage_encryption.active;
  const activeSig = doc?.keys_document.backend_signing.active;
  const pqKeys = doc?.keys_document.triage_encryption.keys ?? [];
  const rotations = doc?.keys_document.backend_signing.rotation_attestations ?? [];

  return (
    <div className="fs-card overflow-hidden">
      <div className="fs-card-header">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Public encryption keys
          </h2>
        </div>
        <button
          type="button"
          onClick={() => void loadAndVerify()}
          disabled={loading}
          className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Re-verify
        </button>
      </div>

      <div className="space-y-3 p-4 text-[12.5px]">
        {error && (
          <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
            {error}
          </div>
        )}

        {verifyState && (
          <div
            className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 ${
              verifyState.valid
                ? "border-[#CFE7D9] bg-[#EEF7F2] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]"
                : "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]"
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              {verifyState.valid ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" />
              ) : (
                <ShieldAlert className="h-4 w-4 shrink-0" />
              )}
              <span>
                {verifyState.valid
                  ? "Key signature verified in your browser"
                  : `Verification failed: ${verifyState.reason}`}
              </span>
            </div>
            <a href="/.well-known/bounty-keys" className="font-mono text-[11px] underline">
              /.well-known/bounty-keys
            </a>
          </div>
        )}

        {activePq && activeSig && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
              <div className="flex items-center justify-between">
                <span className="fs-label">Encryption key</span>
                <span className="fs-pill-shielded">{activePq.kid}</span>
              </div>
              <div className="mt-2 space-y-1 font-mono text-[11.5px]">
                <div>ML-KEM-1024 + X25519 + AES-256-GCM</div>
                <div className="break-all text-[#71717A]">{activePq.fingerprint}</div>
              </div>
            </div>

            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
              <div className="flex items-center justify-between">
                <span className="fs-label">Signing key</span>
                <span className="fs-pill-purple">{activeSig.kid}</span>
              </div>
              <div className="mt-2 space-y-1 font-mono text-[11.5px]">
                <div>ML-DSA-65 (FIPS 204)</div>
                <div className="break-all text-[#71717A]">{activeSig.fingerprint}</div>
              </div>
            </div>
          </div>
        )}

        {doc?.keys_document.unified_across && doc.keys_document.unified_across.length > 0 && (
          <div className="text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
            Networks: <span className="font-mono">{doc.keys_document.unified_across.join(", ")}</span>
          </div>
        )}

        {(pqKeys.length > 1 || rotations.length > 0) && (
          <details className="rounded-lg border border-[#E5E5E0] p-3 dark:border-[#262932]">
            <summary className="cursor-pointer font-medium">
              Key rotation history ({rotations.length} verified)
            </summary>
            <div className="mt-2 space-y-1 font-mono text-[11px] text-[#52525B] dark:text-[#9CA3AF]">
              {pqKeys.map((k) => (
                <div key={k.kid}>
                  {k.kid} ({k.status}) {k.fingerprint.slice(0, 20)}...
                </div>
              ))}
              {rotations.map((r) => (
                <div key={r.statement} className="text-[#157347] dark:text-[#6EE7B7]">
                  Signed rotation: {r.from_kid} to {r.to_kid}
                </div>
              ))}
            </div>
          </details>
        )}
      </div>
    </div>
  );
};
