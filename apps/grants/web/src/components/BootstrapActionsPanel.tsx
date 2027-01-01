import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  ExternalLink,
  Play,
  RefreshCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  BOOTSTRAP_ACTION_KINDS,
  BOOTSTRAP_ACTION_STATES,
  type BootstrapActionRecord,
  type DaoStateSnapshot,
} from "../api/types";
import {
  encodeAdvanceBootstrapSnapshotCalldata,
  encodeAuthorityVetoBootstrapActionCalldata,
  encodeCancelBootstrapActionCalldata,
  encodeExecuteBootstrapActionCalldata,
  encodeExpireBootstrapActionCalldata,
  encodePublicVetoBootstrapActionCalldata,
} from "../api/daoClient";
import {
  ZERO_TAG40_STR,
  formatCountdown,
  formatFort,
  isValidGithubBlobUrl,
  shortHex,
} from "../codec/fip4";
import { CopyButton } from "./StatusPill";
import type { HoneypotSession } from "../wallet/honeypot";

interface BootstrapActionsPanelProps {
  snapshot: DaoStateSnapshot;
  walletSession: HoneypotSession | null;
  myCallerTag: string | null;
  canVote: boolean;
  isAuthority: boolean;
  busyAction: string | null;
  onRunAction: (label: string, dataHex: string) => Promise<void>;
  onOpenExternalLink: (url: string, source: string) => void;
}

export const BootstrapActionsPanel: React.FC<BootstrapActionsPanelProps> = ({
  snapshot,
  walletSession,
  canVote,
  isAuthority,
  busyAction,
  onRunAction,
  onOpenExternalLink,
}) => {
  const [vetoModalAction, setVetoModalAction] = useState<BootstrapActionRecord | null>(null);
  const [authorityVetoReason, setAuthorityVetoReason] = useState("");
  const [filterState, setFilterState] = useState<"all" | "pending" | "closed">("all");

  const actions = snapshot.bootstrapActions ?? [];
  const nowMs = snapshot.blockTimestampMs;
  const pendingCount = actions.filter((a) => a.state === 1 && a.alive).length;

  const filtered = actions.filter((a) => {
    if (filterState === "pending") return a.state === 1;
    if (filterState === "closed") return a.state !== 1;
    return true;
  });

  const renderStateBadge = (a: BootstrapActionRecord) => {
    if (a.state === 1 && !a.alive) {
      return <span className="fs-pill-red">Expired (Cleanup Needed)</span>;
    }
    const meta = BOOTSTRAP_ACTION_STATES[a.state];
    const cls = {
      amber: "fs-pill-amber",
      emerald: "fs-pill-shielded",
      slate: "fs-pill-muted",
      red: "fs-pill-red",
    }[meta.tone];
    return <span className={cls}>{meta.label}</span>;
  };

  return (
    <div className="space-y-4">
      {/* Bounded Bootstrap Authority Status Strip */}
      <div className="fs-card overflow-hidden">
        <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] sm:grid-cols-4 sm:divide-x sm:divide-y-0 dark:divide-[#20242C]">
          <div className="p-4">
            <div className="fs-label">Bootstrap Authority Mode</div>
            <div className="mt-1 flex items-center gap-2">
              {snapshot.bootstrapRetired || !snapshot.bootstrapMode ? (
                <span className="fs-pill-shielded">Permanently Retired</span>
              ) : (
                <span className="fs-pill-amber">Bounded Bootstrap (G1)</span>
              )}
            </div>
            <div className="mt-1 text-[11px] text-[#71717A] dark:text-[#8B949E]">
              7-day fixed timelock · 14-day expiry · &gt;1/3 non-Grexie veto
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Hard 180-Day Sunset</div>
            <div className="mt-1 font-mono text-[14px] font-semibold tabular-nums text-[#111113] dark:text-white">
              {snapshot.bootstrapSunsetMs
                ? snapshot.bootstrapRetired || nowMs >= snapshot.bootstrapSunsetMs
                  ? "Ended"
                  : formatCountdown(snapshot.bootstrapSunsetMs, nowMs)
                : "—"}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
              {snapshot.bootstrapSunsetMs
                ? new Date(snapshot.bootstrapSunsetMs).toLocaleDateString()
                : "Irreversible"}
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Scheduled Actions</div>
            <div className="mt-1 font-mono text-[14px] font-semibold tabular-nums text-[#111113] dark:text-white">
              {snapshot.bootstrapActionCount ?? actions.length} Total ({pendingCount} Live)
            </div>
            <div className="mt-0.5 text-[11px] text-[#71717A] dark:text-[#8B949E]">
              Zero unbounded immediate authority mutations
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Public Veto Protection</div>
            <div className="mt-1 font-mono text-[14px] font-semibold text-[#157347] dark:text-[#6EE7B7]">
              &gt; 33.33% Non-Grexie
            </div>
            <div className="mt-0.5 text-[11px] text-[#71717A] dark:text-[#8B949E]">
              Vetoed actions trigger a 30-day fingerprint cooldown
            </div>
          </div>
        </div>
      </div>

      {/* Filter Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {(
            [
              { id: "all", label: `All (${actions.length})` },
              { id: "pending", label: `Pending (${actions.filter((a) => a.state === 1).length})` },
              { id: "closed", label: `Completed / Vetoed (${actions.filter((a) => a.state !== 1).length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterState(tab.id)}
              className={`rounded-lg border px-3 py-1.5 text-[12px] font-medium transition-colors ${
                filterState === tab.id
                  ? "border-[#111113] bg-[#111113] text-white dark:border-[#F4F4F5] dark:bg-[#F4F4F5] dark:text-[#111113]"
                  : "border-[#E5E5E0] bg-white text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
          bootstrapActionCount() = {snapshot.bootstrapActionCount ?? 0}
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="fs-card px-6 py-12 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
          <ShieldCheck className="mx-auto mb-2 h-6 w-6 text-[#157347] dark:text-[#6EE7B7]" />
          <p className="font-medium text-[#111113] dark:text-white">
            No {filterState === "all" ? "" : `${filterState} `}bootstrap actions on-chain
          </p>
          <p className="mt-1 text-[12px]">
            Under FortitudeGrantsDAO v0.9.5 (G1), any mutating Grexie bootstrap action must be
            scheduled here with a mandatory 7-day fixed timelock and 4-field commit-pinned public
            disclosure so non-Grexie voters can review and cast a &gt;1/3 public veto.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((a) => {
            const vetoPct =
              a.snapshotPower > 0n
                ? Math.min(100, Number((a.vetoWeight * 10000n) / a.snapshotPower) / 100)
                : 0;
            const vetoBarWidth = Math.min(100, (vetoPct / 33.34) * 100);
            const isGithubPinned = isValidGithubBlobUrl(a.rationaleUrl);
            const readyToExecute = a.alive && nowMs >= a.executeAfter;
            const needsSnapshotAdvance = a.alive && a.snapshotPower === 0n;

            return (
              <div key={a.id} className="fs-card overflow-hidden">
                <div className="fs-card-header">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[12px] font-semibold text-[#71717A]">
                      Action #{a.id}
                    </span>
                    <span className="fs-pill-purple">
                      {BOOTSTRAP_ACTION_KINDS[a.kind] || `Kind ${a.kind}`}
                    </span>
                    {renderStateBadge(a)}
                  </div>
                  <div className="flex items-center gap-3 font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                    {a.amount > 0n && (
                      <span className="fs-badge-value font-semibold tabular-nums">
                        {formatFort(a.amount, 2)} FORT
                      </span>
                    )}
                    <span>Scheduled {new Date(a.scheduledAt).toLocaleDateString()}</span>
                  </div>
                </div>

                <div className="space-y-3.5 p-4">
                  {/* Target & 4-Field Disclosure */}
                  <div className="space-y-2 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 dark:border-[#20242C] dark:bg-[#0E1015]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="fs-label">Disclosed Target</div>
                        <div className="mt-0.5 text-[14px] font-semibold text-[#111113] dark:text-white">
                          {a.targetName}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px]">
                        {a.targetId > 0 && (a.kind === 1 || a.kind === 2) && (
                          <Link
                            to={`/proposals?id=${a.targetId}`}
                            className="fs-link rounded border border-[#E5E5E0] bg-white px-2 py-0.5 dark:border-[#262932] dark:bg-[#15171C]"
                          >
                            Proposal #{a.targetId}
                          </Link>
                        )}
                        {a.targetId > 0 && a.kind === 4 && (
                          <span className="rounded border border-[#E5E5E0] bg-white px-2 py-0.5 dark:border-[#262932] dark:bg-[#15171C]">
                            Pool #{a.targetId}
                          </span>
                        )}
                        {a.targetTag && a.targetTag !== ZERO_TAG40_STR && (
                          <span
                            data-pii="true"
                            className="ph-no-capture inline-flex items-center gap-1 text-[#71717A]"
                          >
                            tag40: {shortHex(a.targetTag, 10, 6)}
                            <CopyButton value={a.targetTag} label="Copy target tag40" />
                          </span>
                        )}
                      </div>
                    </div>

                    <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-[#3F3F46] dark:text-[#D4D4D8]">
                      {a.reason}
                    </p>

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-2.5 text-[11.5px] dark:border-[#20242C]">
                      <div className="flex flex-wrap items-center gap-2">
                        {isGithubPinned ? (
                          <>
                            <span className="inline-flex items-center gap-1 rounded-full bg-[#DCFCE7] px-2 py-0.5 text-[10.5px] font-semibold text-[#15803D] dark:bg-[#123322] dark:text-[#6EE7B7]">
                              <CheckCircle2 className="h-3 w-3" /> Commit-Pinned GitHub
                            </span>
                            <button
                              type="button"
                              onClick={() =>
                                onOpenExternalLink(
                                  a.rationaleUrl,
                                  `Bootstrap Action #${a.id} Public Disclosure`
                                )
                              }
                              className="fs-link inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent p-0 font-mono text-[11.5px]"
                            >
                              {shortHex(a.rationaleUrl, 36, 18)}
                              <ExternalLink className="h-3 w-3" />
                            </button>
                          </>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[#B91C1C] dark:text-[#FCA5A5]">
                            <AlertTriangle className="h-3 w-3" /> Invalid disclosure URL
                          </span>
                        )}
                      </div>
                      <div className="inline-flex items-center gap-1 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                        <span>SHA3: {shortHex(a.rationaleHash, 12, 8)}</span>
                        <CopyButton value={a.rationaleHash} label="Copy rationale SHA3-256 hash" />
                      </div>
                    </div>
                  </div>

                  {/* Timelock / Expiry Countdowns & >1/3 Public Veto Progress */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
                    <div className="grid grid-cols-2 gap-3 rounded-lg border border-[#E5E5E0] p-3 md:col-span-5 dark:border-[#20242C]">
                      <div>
                        <div className="fs-label flex items-center gap-1">
                          <Clock className="h-3 w-3" /> 7d Timelock (executeAfter)
                        </div>
                        <div className="mt-1 font-mono text-[13px] font-semibold tabular-nums text-[#111113] dark:text-white">
                          {readyToExecute ? "Timelock Elapsed" : formatCountdown(a.executeAfter, nowMs)}
                        </div>
                        <div className="font-mono text-[10.5px] text-[#71717A]">
                          {new Date(a.executeAfter).toLocaleString()}
                        </div>
                      </div>
                      <div>
                        <div className="fs-label flex items-center gap-1">
                          <AlertTriangle className="h-3 w-3" /> 14d Expiry (expiresAt)
                        </div>
                        <div className="mt-1 font-mono text-[13px] font-semibold tabular-nums text-[#111113] dark:text-white">
                          {nowMs >= a.expiresAt ? "Expired" : formatCountdown(a.expiresAt, nowMs)}
                        </div>
                        <div className="font-mono text-[10.5px] text-[#71717A]">
                          {new Date(a.expiresAt).toLocaleString()}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-col justify-between rounded-lg border border-[#E5E5E0] p-3 md:col-span-7 dark:border-[#20242C]">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        <span className="font-semibold text-[#111113] dark:text-white">
                          Non-Grexie Public Veto (&gt; 1/3 Cancels + 30d Cooldown)
                        </span>
                        <span className="font-mono text-[11.5px] font-semibold tabular-nums text-[#D97706] dark:text-[#FBBF24]">
                          {vetoPct.toFixed(2)}% / 33.34%
                        </span>
                      </div>
                      <div className="my-2 h-2 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#1E222A]">
                        <div
                          style={{ width: `${vetoBarWidth}%` }}
                          className={`h-full rounded-full transition-all ${
                            a.state === 4 || vetoPct > 33.33 ? "bg-[#DC3545]" : "bg-[#D97706]"
                          }`}
                        />
                      </div>
                      <div className="flex flex-wrap items-center justify-between font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                        <span>Veto Weight: {a.vetoWeight.toLocaleString()}</span>
                        <span>
                          Non-Grexie Snapshot Power:{" "}
                          {a.snapshotPower > 0n
                            ? a.snapshotPower.toLocaleString()
                            : "Snapshot pending"}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Interactive Honeypot Actions */}
                  <div className="flex flex-wrap items-center gap-2 border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
                    {needsSnapshotAdvance && (
                      <button
                        type="button"
                        disabled={!walletSession || Boolean(busyAction)}
                        onClick={() =>
                          void onRunAction(
                            `Advance Bootstrap Snapshot #${a.id}`,
                            encodeAdvanceBootstrapSnapshotCalldata(a.id, 128)
                          )
                        }
                        className="fs-btn-secondary"
                      >
                        <RefreshCcw className="h-3.5 w-3.5" />
                        Advance Snapshot
                      </button>
                    )}

                    {a.alive && !isAuthority && (
                      <button
                        type="button"
                        disabled={!walletSession || !canVote || Boolean(busyAction)}
                        onClick={() =>
                          void onRunAction(
                            `Public Veto Bootstrap Action #${a.id}`,
                            encodePublicVetoBootstrapActionCalldata(a.id)
                          )
                        }
                        className="fs-btn-danger"
                        title="Non-Grexie voters may cast a >1/3 public veto against any pending bootstrap action"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" />
                        Public Veto (&gt;1/3)
                      </button>
                    )}

                    {readyToExecute && a.kind !== 8 && (
                      <button
                        type="button"
                        disabled={!walletSession || Boolean(busyAction)}
                        onClick={() =>
                          void onRunAction(
                            `Execute Bootstrap Action #${a.id}`,
                            encodeExecuteBootstrapActionCalldata(a.id)
                          )
                        }
                        className="fs-btn-primary"
                      >
                        <Play className="h-3.5 w-3.5" />
                        Execute Action
                      </button>
                    )}

                    {readyToExecute && a.kind === 8 && (
                      <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                        Authority rotation is governed by GrexieAuthorityRegistry (FIP-120).
                      </span>
                    )}

                    {a.state === 1 && !a.alive && (
                      <button
                        type="button"
                        disabled={!walletSession || Boolean(busyAction)}
                        onClick={() =>
                          void onRunAction(
                            `Expire Bootstrap Action #${a.id}`,
                            encodeExpireBootstrapActionCalldata(a.id)
                          )
                        }
                        className="fs-btn-secondary"
                      >
                        <Clock className="h-3.5 w-3.5" />
                        Expire Action (Cleanup)
                      </button>
                    )}

                    {isAuthority && a.state === 1 && (
                      <>
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() =>
                            void onRunAction(
                              `Cancel Bootstrap Action #${a.id}`,
                              encodeCancelBootstrapActionCalldata(a.id)
                            )
                          }
                          className="fs-btn-secondary"
                        >
                          <Ban className="h-3.5 w-3.5" />
                          Cancel Action
                        </button>
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() => {
                            setAuthorityVetoReason("");
                            setVetoModalAction(a);
                          }}
                          className="fs-btn-danger"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Authority Veto (With Reason)
                        </button>
                      </>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Authority Veto Bootstrap Action Reason Modal */}
      {vetoModalAction && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          onClick={() => !busyAction && setVetoModalAction(null)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#DC3545] dark:text-[#F87171]">
                <ShieldAlert className="h-4 w-4" />
                <span>Authority Veto Bootstrap Action #{vetoModalAction.id}</span>
              </div>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setVetoModalAction(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 p-5">
              <p className="text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
                Immediately cancels pending bootstrap action{" "}
                <strong className="font-mono text-[#111113] dark:text-white">
                  #{vetoModalAction.id}
                </strong>{" "}
                ({vetoModalAction.targetName}) and emits an on-chain cancellation reason.
              </p>
              <div>
                <label className="fs-label mb-1 block">Cancellation Reason (1–512 chars)</label>
                <textarea
                  rows={3}
                  maxLength={512}
                  value={authorityVetoReason}
                  onChange={(e) => setAuthorityVetoReason(e.target.value)}
                  placeholder="Explain why this scheduled bootstrap action is being vetoed..."
                  className="fs-input resize-y text-[12.5px]"
                />
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setVetoModalAction(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!authorityVetoReason.trim() || Boolean(busyAction)}
                onClick={() => {
                  const target = vetoModalAction;
                  const reason = authorityVetoReason.trim();
                  setVetoModalAction(null);
                  void onRunAction(
                    `Authority Veto Bootstrap Action #${target.id}`,
                    encodeAuthorityVetoBootstrapActionCalldata(target.id, reason)
                  );
                }}
                className="fs-btn-danger"
              >
                Confirm Authority Veto
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
