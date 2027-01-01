import React, { useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Hash } from "lucide-react";
import {
  type BootstrapDisclosureInput,
  sha3Hex,
  validateBootstrapDisclosure,
  validateGithubBlobUrl,
} from "../codec/fip4";

interface BootstrapDisclosureFieldsProps {
  value: BootstrapDisclosureInput;
  onChange: (next: BootstrapDisclosureInput) => void;
  compact?: boolean;
}

export const BootstrapDisclosureFields: React.FC<BootstrapDisclosureFieldsProps> = ({
  value,
  onChange,
  compact = false,
}) => {
  const [showHashHelper, setShowHashHelper] = useState(false);
  const [rawDocText, setRawDocText] = useState("");

  const urlCheck = useMemo(
    () => (value.rationaleUrl.trim() ? validateGithubBlobUrl(value.rationaleUrl.trim()) : null),
    [value.rationaleUrl]
  );

  const fullCheck = useMemo(() => validateBootstrapDisclosure(value), [value]);

  return (
    <div
      className={`space-y-2.5 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] dark:border-[#20242C] dark:bg-[#0E1015] ${
        compact ? "p-3" : "p-3.5"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[12px] font-semibold text-[#111113] dark:text-white">
          Mandatory 4-Field Public Disclosure (G1 · 7-Day Fixed Timelock)
        </span>
        {fullCheck.ok ? (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-[#157347] dark:text-[#6EE7B7]">
            <CheckCircle2 className="h-3 w-3" /> Valid
          </span>
        ) : (
          <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
            Commit-pinned GitHub required
          </span>
        )}
      </div>

      <div>
        <div className="mb-1 flex items-center justify-between">
          <label className="fs-label block">Target Name (1–128 chars)</label>
          <span className="font-mono text-[10.5px] text-[#71717A]">
            {value.targetName.length}/128
          </span>
        </div>
        <input
          value={value.targetName}
          onChange={(e) => onChange({ ...value, targetName: e.target.value })}
          maxLength={128}
          placeholder="e.g. Grant #4 or Validator Alice"
          className="fs-input text-[12px]"
          required
        />
      </div>

      <div>
        <div className="mb-1 flex items-center justify-between">
          <label className="fs-label block">Public Reason (1–512 chars)</label>
          <span className="font-mono text-[10.5px] text-[#71717A]">
            {value.reason.length}/512
          </span>
        </div>
        <textarea
          rows={2}
          value={value.reason}
          onChange={(e) => onChange({ ...value, reason: e.target.value })}
          maxLength={512}
          placeholder="Public on-chain rationale for this scheduled bootstrap action"
          className="fs-input resize-y text-[12px]"
          required
        />
      </div>

      <div>
        <label className="fs-label mb-1 block">
          Commit-Pinned GitHub Rationale URL
        </label>
        <input
          value={value.rationaleUrl}
          onChange={(e) => onChange({ ...value, rationaleUrl: e.target.value })}
          placeholder="https://github.com/grexie/fortitude/blob/<40-lower-hex>/docs/disclosures/..."
          className="fs-input font-mono text-[11.5px]"
          required
        />
        {urlCheck && (
          <div
            className={`mt-1 flex items-start gap-1.5 text-[11px] font-medium ${
              urlCheck.ok
                ? "text-[#157347] dark:text-[#6EE7B7]"
                : "text-[#B91C1C] dark:text-[#FCA5A5]"
            }`}
          >
            {urlCheck.ok ? (
              <>
                <CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0" />
                <span>Valid commit-pinned GitHub blob URL</span>
              </>
            ) : (
              <>
                <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                <span>{urlCheck.error}</span>
              </>
            )}
          </div>
        )}
      </div>

      <div>
        <div className="mb-1 flex items-center justify-between">
          <label className="fs-label block">Rationale SHA3-256 Hash (bytes32)</label>
          <button
            type="button"
            onClick={() => setShowHashHelper((v) => !v)}
            className="fs-link inline-flex items-center gap-1 text-[11px] font-medium"
          >
            <Hash className="h-3 w-3" />
            {showHashHelper ? "Hide SHA3 helper" : "Compute from text"}
          </button>
        </div>
        <input
          value={value.rationaleHash}
          onChange={(e) => onChange({ ...value, rationaleHash: e.target.value })}
          placeholder="0x... (64-hex SHA3-256 of pinned rationale document)"
          className="fs-input font-mono text-[11.5px]"
          required
        />
        {showHashHelper && (
          <div className="mt-2 space-y-1.5 rounded-md border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#15171C]">
            <textarea
              rows={2}
              value={rawDocText}
              onChange={(e) => setRawDocText(e.target.value)}
              placeholder="Paste exact markdown file contents to compute SHA3-256..."
              className="fs-input font-mono text-[11px]"
            />
            <button
              type="button"
              disabled={!rawDocText}
              onClick={() => onChange({ ...value, rationaleHash: sha3Hex(rawDocText) })}
              className="fs-btn-secondary py-1 text-[11px]"
            >
              Fill SHA3-256 Digest
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
