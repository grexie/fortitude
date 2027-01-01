import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Award,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Hash,
  Lock,
  ShieldAlert,
} from "lucide-react";
import { bountyApi } from "../api/client";
import type { PublicSubmissionEntry, PublicSubmissionsResponse } from "../api/types";
import { verifyDisclosedSubmissionCommitment } from "../crypto/pqBounty";

type LedgerTab = "all" | "disclosed" | "pending" | "tips";

const HEX_TX_RE = /^0x[0-9a-fA-F]{64}$/;

function explorerLinkForTx(
  txHash: string | null | undefined,
  chainId: number | null | undefined
): { url: string; label: string } | null {
  if (!txHash || !HEX_TX_RE.test(txHash)) return null;
  if (chainId === 8453) {
    return { url: `https://basescan.org/tx/${txHash}`, label: "BaseScan (8453)" };
  }
  if (chainId === 4134) {
    return { url: `https://fortscan.grexie.com/tx/${txHash}`, label: "Fortscan (4134)" };
  }
  if (chainId === 4314) {
    return {
      url: `https://testnet-maranaia.fortscan.grexie.com/tx/${txHash}`,
      label: "Fortscan (4314)",
    };
  }
  return null;
}

function formatUtc(ms: number | null | undefined): string {
  if (!ms) return "Pending";
  try {
    return new Date(ms).toISOString().replace("T", " ").replace(".000Z", " UTC");
  } catch {
    return String(ms);
  }
}

function statusLabel(status: PublicSubmissionEntry["public_status"]): string {
  switch (status) {
    case "pending_review":
      return "Pending review";
    case "in_progress":
      return "In progress";
    case "awaiting_disclosure":
      return "Awaiting disclosure";
    case "withdrawn":
      return "Withdrawn";
    case "closed":
      return "Closed";
    case "disclosed":
      return "Disclosed";
    default:
      return status;
  }
}

function anchorStatusLabel(status: PublicSubmissionEntry["anchor_status"]): string {
  switch (status) {
    case "anchored_onchain":
      return "Anchored on-chain";
    case "anchored_blocktsa":
      return "Anchored via BlockTSA";
    default:
      return "Queued for anchor";
  }
}

export const DisclosuresPage: React.FC = () => {
  const [data, setData] = useState<PublicSubmissionsResponse | null>(null);
  const [tab, setTab] = useState<LedgerTab>("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [verifyResults, setVerifyResults] = useState<
    Record<
      string,
      {
        valid: boolean;
        recomputedContentCommitment?: string;
        recomputedReportCommitment?: string;
        reason?: string;
      }
    >
  >({});

  useEffect(() => {
    void bountyApi
      .getSubmissions("all")
      .then((res) => setData(res))
      .catch((e: unknown) =>
        setError(e instanceof Error ? e.message : "Failed to load submissions")
      )
      .finally(() => setLoading(false));
  }, []);

  const handleCopy = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
  };

  const handleVerifyLocal = (sub: PublicSubmissionEntry) => {
    const res = verifyDisclosedSubmissionCommitment(sub);
    setVerifyResults((prev) => ({ ...prev, [sub.report_id]: res }));
  };

  const submissions = data?.submissions ?? [];
  const tips = data?.tips ?? [];
  const counts = data?.counts ?? { total: 0, pending: 0, disclosed: 0, tips: 0 };

  const visibleSubmissions = submissions.filter((s) => {
    if (tab === "disclosed") return s.disclosed;
    if (tab === "pending") return !s.disclosed;
    if (tab === "tips") return false;
    return true;
  });

  const showTips = tab === "all" || tab === "tips";

  const renderHashRow = (
    copyId: string,
    label: string,
    value: string | null | undefined,
    explorer?: { url: string; label: string } | null
  ) => {
    if (!value) return null;
    return (
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px] text-[#52525B] dark:text-[#9CA3AF]">
        <span className="font-semibold text-[#111113] dark:text-[#E4E4E7]">{label}:</span>
        <span className="break-all">{value}</span>
        <button
          type="button"
          onClick={() => handleCopy(copyId, value)}
          title={`Copy ${label}`}
          className="inline-flex items-center gap-0.5 rounded border border-[#E5E5E0] bg-white px-1.5 py-0.5 text-[10px] text-[#52525B] hover:bg-[#F4F4F5] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#A1A1AA]"
        >
          {copiedKey === copyId ? (
            <>
              <Check className="h-2.5 w-2.5 text-[#157347]" /> Copied
            </>
          ) : (
            <>
              <Copy className="h-2.5 w-2.5" /> Copy
            </>
          )}
        </button>
        {explorer && (
          <a
            href={explorer.url}
            target="_blank"
            rel="noopener noreferrer"
            className="fs-link inline-flex items-center gap-1 text-[10.5px]"
          >
            {explorer.label} <ExternalLink className="h-2.5 w-2.5" />
          </a>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-[22px] font-bold tracking-tight">Disclosures</h1>
        <p className="mt-1 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
          All valid reports appear here with their timestamped hashes. Details stay hidden until a
          fix is released and published. Spam and unrewarded duplicates are excluded.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="fs-card p-3.5">
          <div className="fs-label">Total</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums">{counts.total}</div>
        </div>
        <div className="fs-card p-3.5">
          <div className="fs-label">Pending</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
            {counts.pending}
          </div>
        </div>
        <div className="fs-card p-3.5">
          <div className="fs-label">Disclosed</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums text-[#157347] dark:text-[#6EE7B7]">
            {counts.disclosed}
          </div>
        </div>
        <div className="fs-card p-3.5">
          <div className="fs-label">Tips</div>
          <div className="mt-1 font-mono text-[20px] font-bold tabular-nums">{counts.tips}</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-b border-[#E5E5E0] pb-3 dark:border-[#262932]">
        {(
          [
            { id: "all", label: `All (${counts.total})` },
            { id: "disclosed", label: `Disclosed (${counts.disclosed})` },
            { id: "pending", label: `Pending (${counts.pending})` },
            { id: "tips", label: `Contributor tips (${counts.tips})` },
          ] as Array<{ id: LedgerTab; label: string }>
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={
              tab === t.id
                ? "fs-btn-primary h-[32px] px-3 text-[12px]"
                : "fs-btn-secondary h-[32px] px-3 text-[12px]"
            }
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {loading ? (
        <div className="fs-card p-6 text-center text-[13px] text-[#71717A]">
          Loading submissions...
        </div>
      ) : (
        <>
          {tab !== "tips" && (
            <section className="space-y-4">
              {visibleSubmissions.length === 0 ? (
                <div className="fs-card p-6 text-center text-[13px] text-[#71717A]">
                  No submissions in this view yet.
                </div>
              ) : (
                visibleSubmissions.map((sub) => {
                  const explorer = explorerLinkForTx(sub.onchain_tx_hash, sub.onchain_chain_id);
                  const vr = verifyResults[sub.report_id];

                  if (!sub.disclosed) {
                    return (
                      <article
                        key={sub.report_id}
                        className="fs-card space-y-3 border-l-4 border-l-[#4E2A9E] p-4 dark:border-l-[#8B5CF6]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[12px] font-bold text-[#71717A]">
                              #{sub.sequence}
                            </span>
                            <span className="font-mono text-[13px] font-semibold">
                              {sub.report_id}
                            </span>
                            <span className="fs-pill-purple">
                              <Lock className="h-3 w-3" />
                              Redacted until fix released
                            </span>
                            <span className="fs-pill-muted">{statusLabel(sub.public_status)}</span>
                            {sub.platform_version && (
                              <span className="fs-pill-muted font-mono">
                                {sub.platform_version}
                              </span>
                            )}
                          </div>
                          <span className="fs-pill-shielded">
                            {anchorStatusLabel(sub.anchor_status)}
                          </span>
                        </div>

                        <div className="space-y-1.5 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
                          {renderHashRow(
                            `${sub.report_id}:rc`,
                            "report_commitment",
                            sub.report_commitment
                          )}
                          {renderHashRow(`${sub.report_id}:root`, "anchor_root", sub.anchor_root)}
                          {renderHashRow(
                            `${sub.report_id}:tsa`,
                            "blocktsa_digest",
                            sub.blocktsa_digest
                          )}
                          {renderHashRow(
                            `${sub.report_id}:tx`,
                            sub.onchain_chain_id
                              ? `onchain_tx (chain ${sub.onchain_chain_id})`
                              : "onchain_tx",
                            sub.onchain_tx_hash,
                            explorer
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11px] text-[#71717A]">
                          <span>Received: {formatUtc(sub.received_at_ms)}</span>
                          <span>Anchored: {formatUtc(sub.anchored_at_ms)}</span>
                        </div>
                      </article>
                    );
                  }

                  return (
                    <article
                      key={sub.report_id}
                      className="fs-card space-y-3 border-l-4 border-l-[#157347] p-5 dark:border-l-[#34D399]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[12px] font-bold text-[#71717A]">
                            #{sub.sequence}
                          </span>
                          {sub.severity && (
                            <span className="fs-pill-amber uppercase">{sub.severity}</span>
                          )}
                          {sub.amount_fort !== undefined && (
                            <span className="fs-pill-shielded">
                              {sub.amount_fort.toLocaleString()} FORT
                            </span>
                          )}
                          {sub.payout_status && (
                            <span className="fs-pill-purple">{sub.payout_status}</span>
                          )}
                          {sub.platform_version && (
                            <span className="fs-pill-muted font-mono">{sub.platform_version}</span>
                          )}
                        </div>
                        <span className="text-[12px] text-[#71717A]">
                          Credit:{" "}
                          {sub.attributed && sub.credit_handle ? (
                            <Link to={`/r/${sub.credit_handle}`} className="fs-link font-medium">
                              @{sub.credit_handle}
                            </Link>
                          ) : (
                            <span className="font-mono">
                              {sub.recipient_name ?? "anonymous researcher"}
                            </span>
                          )}
                        </span>
                      </div>

                      <h3 className="text-[16px] font-bold text-[#111113] dark:text-white">
                        {sub.title || sub.report_id}
                      </h3>
                      {(sub.summary || sub.reason) && (
                        <p className="text-[13px] text-[#52525B] dark:text-[#A1A1AA]">
                          {sub.summary || sub.reason}
                        </p>
                      )}
                      {sub.finding && (
                        <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 font-mono text-[12px] text-[#111113] dark:border-[#262932] dark:bg-[#101216] dark:text-[#E4E4E7]">
                          {sub.finding}
                        </pre>
                      )}

                      <div className="space-y-1.5 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
                        {renderHashRow(
                          `${sub.report_id}:rc`,
                          "report_commitment",
                          sub.report_commitment
                        )}
                        {renderHashRow(
                          `${sub.report_id}:cc`,
                          "content_commitment",
                          sub.content_commitment
                        )}
                        {renderHashRow(`${sub.report_id}:root`, "anchor_root", sub.anchor_root)}
                        {renderHashRow(
                          `${sub.report_id}:tsa`,
                          "blocktsa_digest",
                          sub.blocktsa_digest
                        )}
                        {renderHashRow(
                          `${sub.report_id}:tx`,
                          sub.onchain_chain_id
                            ? `onchain_tx (chain ${sub.onchain_chain_id})`
                            : "onchain_tx",
                          sub.onchain_tx_hash,
                          explorer
                        )}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[#71717A]">
                          <span>{sub.report_id}</span>
                          {sub.fix_reference && <span>fix: {sub.fix_reference}</span>}
                          <span>Published: {formatUtc(sub.published_at_ms)}</span>
                          {sub.rationale_url && (
                            <a
                              href={sub.rationale_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="fs-link inline-flex items-center gap-1"
                            >
                              Rationale <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleVerifyLocal(sub)}
                            className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                          >
                            <Hash className="h-3.5 w-3.5" />
                            Verify hash locally
                          </button>
                          {vr &&
                            (vr.valid ? (
                              <span className="fs-pill-shielded">
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                Hash verified
                              </span>
                            ) : (
                              <span className="fs-pill-amber">
                                <ShieldAlert className="h-3.5 w-3.5" />
                                {vr.reason ?? "Hash mismatch"}
                              </span>
                            ))}
                        </div>
                      </div>

                      {vr?.valid && (
                        <div className="rounded-md border border-[#CFE7D9] bg-[#EEF7F2] px-3 py-2 font-mono text-[10.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                          <div className="break-all">
                            contentCommitment = {vr.recomputedContentCommitment}
                          </div>
                          <div className="break-all">
                            reportCommitment = {vr.recomputedReportCommitment}
                          </div>
                        </div>
                      )}
                    </article>
                  );
                })
              )}
            </section>
          )}

          {showTips && (
            <section className="space-y-4">
              <h2 className="flex items-center gap-2 text-[15px] font-semibold">
                <Award className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                Contributor tips ({tips.length})
              </h2>
              {tips.length === 0 ? (
                <div className="fs-card p-6 text-center text-[13px] text-[#71717A]">
                  No contributor tips have been awarded yet.
                </div>
              ) : (
                tips.map((t) => (
                  <article key={t.tip_id} className="fs-card space-y-2 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="fs-pill-shielded">
                          {t.amount_fort.toLocaleString()} FORT
                        </span>
                        <span className="fs-pill-purple">{t.bucket}</span>
                        <span className="fs-pill-muted">{t.status}</span>
                        {t.linked_report_id && (
                          <span className="font-mono text-[11.5px] text-[#71717A]">
                            {t.linked_report_id}
                          </span>
                        )}
                      </div>
                      <span className="text-[12px] text-[#71717A]">
                        {t.attributed && t.credit_handle ? (
                          <Link to={`/r/${t.credit_handle}`} className="fs-link font-medium">
                            @{t.credit_handle}
                          </Link>
                        ) : (
                          <span className="font-mono">{t.recipient_name}</span>
                        )}
                      </span>
                    </div>
                    <p className="text-[13px] text-[#111113] dark:text-[#F4F4F5]">{t.reason}</p>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[#71717A]">
                      <a
                        href={t.rationale_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="fs-link inline-flex items-center gap-1"
                      >
                        Rationale <ExternalLink className="h-3 w-3" />
                      </a>
                      <span>hash: {t.rationale_hash.slice(0, 18)}...</span>
                    </div>
                  </article>
                ))
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
};
