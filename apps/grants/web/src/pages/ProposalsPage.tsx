import React, { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Award,
  Ban,
  CheckCircle2,
  Clock,
  ExternalLink,
  FilePlus2,
  Flag,
  MessageCircle,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
  Wallet,
  X,
} from "lucide-react";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import {
  clearDiscussionToken,
  ensureDiscussionSession,
  fetchProposalDiscussion,
  fetchProposalsDiscussionSummary,
  getSavedDiscussionToken,
  reactToProposal,
  submitContentReport,
  subscribeDiscussionSignIn,
  type ProposalComment,
  type ProposalDiscussionSummary,
  type ProposalSentiment,
  type ReportCategory,
} from "../api/commentsApi";
import {
  DAO_POOLS,
  NETWORKS,
  type DaoStateSnapshot,
  type GrantProposal,
  type L1SponsorStatus,
  type ParticipantRecord,
  type PoolId,
} from "../api/types";
import {
  computeL1SponsorTelemetry,
  formatFort,
  formatFortMetric,
  formatFortRemaining,
  shortHex,
} from "../codec/fip4";
import {
  encodeCastVoteCalldata,
  encodeClaimGrantVestedCalldata,
  encodeRevokeGrantCalldata,
  encodeSimpleProposalActionCalldata,
  fetchProposalsRange,
  isGrantAuthorityCaller,
} from "../api/daoClient";
import { CommentsFeed } from "../components/CommentsFeed";
import {
  ExternalLinkWarningModal,
  parseSafeHttpUrl,
  type PendingExternalLink,
} from "../components/ExternalLinkGuard";
import { PoolBadge, StatusPill } from "../components/StatusPill";
import { VestingChart } from "../components/VestingChart";
import {
  HONEYPOT_ORIGIN,
  type HoneypotPayoutSlotSpec,
  type HoneypotSession,
} from "../wallet/honeypot";

interface ProposalsPageProps {
  snapshot: DaoStateSnapshot;
  l1SponsorStatus?: L1SponsorStatus | null;
  walletSession: HoneypotSession | null;
  myCallerTag: string | null;
  myParticipant: ParticipantRecord | null;
  onConnectWallet: () => void;
  onExecuteTx: (
    label: string,
    dataHex: string,
    valueWei?: bigint,
    payoutSlots?: HoneypotPayoutSlotSpec[]
  ) => Promise<string | null>;
}

export const ProposalsPage: React.FC<ProposalsPageProps> = ({
  snapshot,
  l1SponsorStatus,
  walletSession,
  myCallerTag,
  myParticipant,
  onConnectWallet,
  onExecuteTx,
}) => {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialPoolParam = Number(searchParams.get("pool") || 0);
  const initialStatusParam = Number(searchParams.get("status") || 0);
  const recommendedVote = (searchParams.get("vote") || "").toLowerCase();
  const [poolFilter, setPoolFilter] = useState<PoolId | 0>(
    initialPoolParam >= 1 && initialPoolParam <= 4 ? (initialPoolParam as PoolId) : 0
  );
  const [statusFilter, setStatusFilter] = useState<number>(
    initialStatusParam >= 1 && initialStatusParam <= 7 ? initialStatusParam : 0
  );
  const [textQuery, setTextQuery] = useState<string>(searchParams.get("q") || "");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [txResult, setTxResult] = useState<{ label: string; hash: string } | null>(null);
  const [txError, setTxError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<GrantProposal | null>(null);
  const [revokeAsFraud, setRevokeAsFraud] = useState<boolean>(false);
  const [externalLinkWarning, setExternalLinkWarning] = useState<PendingExternalLink | null>(null);
  const [reportProposalTarget, setReportProposalTarget] = useState<GrantProposal | null>(null);
  const [reportProposalCategory, setReportProposalCategory] = useState<ReportCategory>("phishing");
  const [reportProposalDetails, setReportProposalDetails] = useState("");
  const [reportProposalBusy, setReportProposalBusy] = useState(false);
  const [reportProposalFeedback, setReportProposalFeedback] = useState<string | null>(null);

  // Off-chain DynamoDB discussion & open community thumbs up/down sentiment
  const [discussionToken, setDiscussionToken] = useState<string | null>(() =>
    getSavedDiscussionToken(walletSession?.fortAddress)
  );
  const [comments, setComments] = useState<ProposalComment[]>([]);
  const [hiddenReportedCount, setHiddenReportedCount] = useState(0);
  const [sentiment, setSentiment] = useState<ProposalSentiment>({
    up: 0,
    down: 0,
    score: 0,
    my_reaction: 0,
  });
  const [discussionLoading, setDiscussionLoading] = useState(false);
  const [reactBusy, setReactBusy] = useState(false);
  const [waitingSignIn, setWaitingSignIn] = useState(false);
  const [reactError, setReactError] = useState<string | null>(null);
  const [summaries, setSummaries] = useState<Record<number, ProposalDiscussionSummary>>({});

  useEffect(() => subscribeDiscussionSignIn(setWaitingSignIn), []);
  // `[DAO-004]` Cursor-paginated older proposals beyond the initial 50-item window
  const [olderProposals, setOlderProposals] = useState<GrantProposal[]>([]);
  const [loadingOlder, setLoadingOlder] = useState(false);

  useEffect(() => {
    setOlderProposals([]);
  }, [snapshot.chainId, snapshot.daoContract]);

  const allProposals = useMemo(() => {
    if (olderProposals.length === 0) return snapshot.proposals;
    const seen = new Set(snapshot.proposals.map((p) => p.id));
    return [...snapshot.proposals, ...olderProposals.filter((p) => !seen.has(p.id))];
  }, [snapshot.proposals, olderProposals]);

  const oldestLoadedId = useMemo(
    () => (allProposals.length > 0 ? Math.min(...allProposals.map((p) => p.id)) : 0),
    [allProposals]
  );

  const handleLoadOlderProposals = async () => {
    if (loadingOlder || !snapshot.daoContract || oldestLoadedId <= 1) return;
    setLoadingOlder(true);
    try {
      const handleByTag = new Map(
        snapshot.participants.map((p) => [p.callerTag.toLowerCase(), p.handle])
      );
      const endPid = oldestLoadedId - 1;
      const startPid = Math.max(1, endPid - 49);
      const { proposals: nextBatch } = await fetchProposalsRange(
        snapshot.chainId,
        snapshot.daoContract,
        startPid,
        endPid,
        handleByTag
      );
      setOlderProposals((prev) => [...prev, ...nextBatch]);
    } finally {
      setLoadingOlder(false);
    }
  };

  useEffect(() => {
    setDiscussionToken(getSavedDiscussionToken(walletSession?.fortAddress));
  }, [walletSession?.fortAddress]);

  const filtered = useMemo(() => {
    const q = textQuery.trim().toLowerCase();
    return allProposals.filter((p) => {
      if (poolFilter !== 0 && p.poolId !== poolFilter) return false;
      if (statusFilter !== 0 && p.status !== statusFilter) return false;
      if (q) {
        const hay = `${p.id} ${p.title} ${p.applicantHandle || ""} ${p.applicant}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allProposals, poolFilter, statusFilter, textQuery]);

  const selectedId = Number(searchParams.get("id") || filtered[0]?.id || 0);
  const selected: GrantProposal | undefined =
    allProposals.find((p) => p.id === selectedId) ?? filtered[0];

  const proposalIdsKey = useMemo(
    () => allProposals.map((p) => p.id).join(","),
    [allProposals]
  );

  // Load lightweight off-chain comment counts & sentiment scores for the directory
  useEffect(() => {
    let active = true;
    const ids = proposalIdsKey
      ? proposalIdsKey
          .split(",")
          .map((s) => Number(s))
          .filter((n) => Number.isFinite(n) && n > 0)
      : [];
    if (ids.length === 0) {
      setSummaries({});
      return;
    }
    void fetchProposalsDiscussionSummary(snapshot.chainId, ids, discussionToken)
      .then((res) => {
        if (active) setSummaries(res);
      })
      .catch((e: unknown) => {
        console.error("[grants:proposals] fetchProposalsDiscussionSummary failed", formatErrorDetails(e));
      });
    return () => {
      active = false;
    };
  }, [snapshot.chainId, proposalIdsKey, discussionToken]);

  // Load full comments + sentiment for the currently selected proposal
  useEffect(() => {
    let active = true;
    if (!selected) {
      setComments([]);
      setHiddenReportedCount(0);
      setSentiment({ up: 0, down: 0, score: 0, my_reaction: 0 });
      return;
    }
    setReactError(null);
    setDiscussionLoading(true);
    void fetchProposalDiscussion(snapshot.chainId, selected.id, discussionToken)
      .then((data) => {
        if (!active) return;
        setComments(data.comments);
        setHiddenReportedCount(data.hidden_reported_count);
        setSentiment(data.sentiment);
        setSummaries((prev) => ({
          ...prev,
          [selected.id]: {
            comment_count: data.comments.length,
            ...data.sentiment,
          },
        }));
      })
      .catch((e: unknown) => {
        console.error("[grants:proposals] fetchProposalDiscussion failed", formatErrorDetails(e));
        if (active) {
          setComments([]);
          setHiddenReportedCount(0);
          setSentiment({ up: 0, down: 0, score: 0, my_reaction: 0 });
        }
      })
      .finally(() => {
        if (active) setDiscussionLoading(false);
      });
    return () => {
      active = false;
    };
  }, [snapshot.chainId, selected?.id, discussionToken]);

  useEffect(() => {
    setReactError(null);
  }, [walletSession?.sessionTopic]);

  const handleProposalReact = async (dir: 1 | -1) => {
    if (!selected || reactBusy) return;
    if (!walletSession) {
      onConnectWallet();
      return;
    }
    setReactError(null);
    setReactBusy(true);
    try {
      let token = await ensureDiscussionSession(walletSession, snapshot.chainId);
      setDiscussionToken(token);
      let next: ProposalSentiment;
      try {
        next = await reactToProposal({
          token,
          chainId: snapshot.chainId,
          proposalId: selected.id,
          reaction: dir,
        });
      } catch (err: any) {
        if (err?.status === 401) {
          await clearDiscussionToken(walletSession.fortAddress);
          token = await ensureDiscussionSession(walletSession, snapshot.chainId);
          setDiscussionToken(token);
          next = await reactToProposal({
            token,
            chainId: snapshot.chainId,
            proposalId: selected.id,
            reaction: dir,
          });
        } else {
          throw err;
        }
      }
      setSentiment(next);
      setSummaries((prev) => ({
        ...prev,
        [selected.id]: {
          comment_count: prev[selected.id]?.comment_count ?? comments.length,
          ...next,
        },
      }));
    } catch (e: unknown) {
      console.error("[grants:proposals] reactToProposal failed", formatErrorDetails(e));
      setReactError(e instanceof Error ? e.message : "Could not save reaction.");
    } finally {
      setReactBusy(false);
    }
  };

  const formatSignedScore = (score: number): string =>
    score > 0 ? `+${score}` : String(score);

  const isAuthority = Boolean(
    walletSession &&
      isGrantAuthorityCaller(myCallerTag ?? myParticipant?.callerTag, snapshot.grantAuthority)
  );
  const isReviewer = Boolean(myParticipant && myParticipant.reviewerBps >= 5000);
  const canVote = Boolean(myParticipant && myParticipant.votingPower > 0n);
  const isRecipient = Boolean(
    selected &&
      myParticipant &&
      myParticipant.callerTag.toLowerCase() === selected.recipient.toLowerCase()
  );

  const runAction = async (
    label: string,
    dataHex: string,
    payoutSlots?: HoneypotPayoutSlotSpec[]
  ) => {
    setTxError(null);
    setTxResult(null);
    setBusyAction(label);
    try {
      const hash = await onExecuteTx(label, dataHex, 0n, payoutSlots);
      if (hash) setTxResult({ label, hash });
    } catch (e: unknown) {
      console.error(`[grants:proposals] ${label} failed`, formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Transaction failed");
    } finally {
      setBusyAction(null);
    }
  };

  const isBootstrapApproved = (p: GrantProposal): boolean =>
    (p.status === 3 || p.status === 4 || p.status === 7) &&
    (p.timelockEta === 0 || (p.vestingStartAt > 0 && p.vestingStartAt < p.timelockEta));

  const net = NETWORKS[snapshot.chainId];

  return (
    <div className="space-y-4">
      {/* Fortscan-style Subpage Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div>
          <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[#111113] dark:text-white">
            Grant Proposals &amp; Reputation Voting
          </h1>
          <p className="mt-0.5 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Reputation-weighted governance over {net.badge}. Dissenting votes never reduce standing;
            awarded grants vest per proposal terms into Honeypot shielded notes.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={textQuery}
            onChange={(e) => setTextQuery(e.target.value)}
            placeholder="Filter proposals…"
            className="fs-input h-[36px] w-44 py-0 text-[12.5px]"
          />
          <select
            value={poolFilter}
            onChange={(e) => setPoolFilter(Number(e.target.value) as PoolId | 0)}
            className="fs-select w-auto text-[12.5px]"
          >
            <option value={0}>All 4 Pools</option>
            {DAO_POOLS.map((p) => (
              <option key={p.id} value={p.id}>
                Pool {p.id}: {p.shortName}
              </option>
            ))}
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(Number(e.target.value))}
            className="fs-select w-auto text-[12.5px]"
          >
            <option value={0}>All Statuses</option>
            <option value={1}>Voting Open</option>
            <option value={2}>Timelock Queued</option>
            <option value={3}>Awarded</option>
            <option value={4}>Completed</option>
            <option value={6}>Vetoed</option>
          </select>
          <Link to="/apply" className="fs-btn-primary">
            <FilePlus2 className="h-3.5 w-3.5" />
            New Proposal
          </Link>
        </div>
      </div>

      {txResult && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-4 py-2.5 text-[12.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#7CE0B0]">
          <span className="flex items-start gap-2 font-medium leading-relaxed">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              {txResult.label} submitted via Honeypot, Tx:{" "}
              <code className="font-mono">{shortHex(txResult.hash, 12, 8)}</code>
            </span>
          </span>
          <div className="flex items-center gap-3">
            <a
              href={`${net.explorerUrl}/tx/${txResult.hash}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-semibold underline"
            >
              View on Fortscan <ExternalLink className="h-3.5 w-3.5" />
            </a>
            <a
              href={HONEYPOT_ORIGIN}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-semibold underline"
            >
              Open Honeypot <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
        </div>
      )}

      {txError && (
        <div className="rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-4 py-2.5 text-[12.5px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {txError}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left: Proposal Directory */}
        <div className="fs-card overflow-hidden lg:col-span-5">
          <div className="fs-card-header">
            <span className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
              Proposals ({filtered.length})
            </span>
            <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
              {snapshot.isLive ? "Live On-Chain" : "Offline"}
            </span>
          </div>
          <div className="divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
            {filtered.length === 0 ? (
              <div className="px-4 py-12 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
                <p>No grant proposals match this filter yet.</p>
                <Link to="/apply" className="fs-btn-primary mt-3">
                  <FilePlus2 className="h-3.5 w-3.5" /> Submit First Grant Proposal
                </Link>
              </div>
            ) : (
              filtered.map((p) => {
                const active = selected?.id === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSearchParams({ id: String(p.id) })}
                    className={`w-full px-4 py-3 text-left transition-colors ${
                      active
                        ? "bg-[#F0F7FC] dark:bg-[#102030]/70"
                        : "hover:bg-[#FAFAF8] dark:hover:bg-[#171A21]"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[11px] font-semibold text-[#71717A]">
                          #{p.id}
                        </span>
                        <PoolBadge poolId={p.poolId} />
                      </div>
                      <div className="flex items-center gap-1.5">
                        {isBootstrapApproved(p) && (
                          <span className="fs-pill-purple">Bootstrap</span>
                        )}
                        <StatusPill status={p.status} poolId={p.poolId} />
                      </div>
                    </div>
                    <div className="mt-1.5 text-[13px] font-semibold text-[#111113] dark:text-white">
                      {p.title}
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 text-[12px] text-[#71717A] dark:text-[#8B949E]">
                      <span data-pii="true" className="ph-no-capture truncate">
                        {p.applicantHandle || shortHex(p.applicant, 8, 6)}
                        {p.voterCount > 0 ? ` · ${p.voterCount} on-chain vote${p.voterCount === 1 ? "" : "s"}` : ""}
                      </span>
                      <div className="flex shrink-0 items-center gap-2.5">
                        {(() => {
                          const sum = summaries[p.id];
                          if (!sum) return null;
                          return (
                            <>
                              {(sum.up > 0 || sum.down > 0) && (
                                <span
                                  className={`inline-flex items-center gap-0.5 font-mono text-[11px] font-semibold ${
                                    sum.score > 0
                                      ? "text-[#15803D] dark:text-[#56D39A]"
                                      : sum.score < 0
                                        ? "text-[#DC2626] dark:text-[#F87171]"
                                        : "text-[#71717A] dark:text-[#8B949E]"
                                  }`}
                                  title={`Community sentiment: ${sum.up} up, ${sum.down} down`}
                                >
                                  {sum.score < 0 ? (
                                    <ThumbsDown className="h-3 w-3" />
                                  ) : (
                                    <ThumbsUp className="h-3 w-3" />
                                  )}
                                  {formatSignedScore(sum.score)}
                                </span>
                              )}
                              {sum.comment_count > 0 && (
                                <span
                                  className="inline-flex items-center gap-0.5 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]"
                                  title={`${sum.comment_count} comments`}
                                >
                                  <MessageCircle className="h-3 w-3" />
                                  {sum.comment_count}
                                </span>
                              )}
                            </>
                          );
                        })()}
                        <span className="font-mono font-medium text-[#111113] dark:text-[#EAECEF]">
                          {formatFort(p.requestedAmount, 0)} FORT
                        </span>
                      </div>
                    </div>
                  </button>
                );
              })
            )}
            {oldestLoadedId > 1 && (
              <div className="p-3 text-center">
                <button
                  type="button"
                  disabled={loadingOlder}
                  onClick={() => void handleLoadOlderProposals()}
                  className="fs-btn-secondary w-full justify-center text-[12px]"
                >
                  {loadingOlder
                    ? "Loading Older Proposals…"
                    : `Load Older Proposals (#1–#${oldestLoadedId - 1} of ${snapshot.totalProposalCount})`}
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Right: Selected Proposal Inspector, Sentiment, Actions & Discussion Feed */}
        <div className="space-y-4 lg:col-span-7">
          {!selected ? (
            <div className="fs-card p-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
              Select a grant proposal to inspect its per-grant vesting schedule, reputation tally,
              and Honeypot governance actions.
            </div>
          ) : (
            <>
            <div className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[12px] font-semibold text-[#71717A]">
                    Proposal #{selected.id}
                  </span>
                  <PoolBadge poolId={selected.poolId} />
                  <StatusPill status={selected.status} poolId={selected.poolId} />
                  {isBootstrapApproved(selected) && (
                    <span className="fs-pill-purple">Bootstrap Approved</span>
                  )}
                </div>
                <span className="fs-badge-value text-[12.5px] font-semibold tabular-nums">
                  {formatFort(selected.requestedAmount, 2)} FORT
                </span>
              </div>

              <div className="space-y-4 p-4">
                <div>
                  <h2 className="text-[16px] font-semibold text-[#111113] dark:text-white">
                    {selected.title}
                  </h2>
                  <div className="mt-1.5 flex flex-wrap items-center gap-4 text-[12px] text-[#71717A] dark:text-[#8B949E]">
                    <span data-pii="true" className="ph-no-capture">
                      Applicant:{" "}
                      <strong className="text-[#111113] dark:text-[#EAECEF]">
                        {selected.applicantHandle || shortHex(selected.applicant, 10, 6)}
                      </strong>
                    </span>
                    {selected.specUri &&
                      (() => {
                        const safeSpecUrl = parseSafeHttpUrl(selected.specUri);
                        if (!safeSpecUrl) {
                          return (
                            <span
                              className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]"
                              title={selected.specUri}
                            >
                              Spec URI: {shortHex(selected.specUri, 20, 10)}
                            </span>
                          );
                        }
                        // `[DAO-015]` Render as <button type="button"> with NO href attribute so
                        // middle/Cmd/right-click cannot bypass the external link warning modal.
                        return (
                          <button
                            type="button"
                            onClick={() => {
                              setExternalLinkWarning({
                                url: safeSpecUrl.href,
                                source: `Proposal #${selected.id} Specification`,
                              });
                            }}
                            className="fs-link inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent p-0"
                          >
                            Specification <ExternalLink className="h-3 w-3" />
                          </button>
                        );
                      })()}
                    <span className="font-mono text-[11px]">
                      SHA3: {shortHex(selected.specHash, 10, 6)}
                    </span>
                  </div>

                  {/* Open Off-Chain Community Sentiment Bar (Thumbs Up / Down + Aggregate Score) */}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2 dark:border-[#20242C] dark:bg-[#12141A]">
                    <div className="flex items-center gap-2">
                      <span className="text-[12px] font-medium text-[#52525B] dark:text-[#A1A1AA]">
                        Off-Chain Community Signal (Non-Binding)
                      </span>
                      <span
                        className={`inline-flex items-center rounded-full px-2 py-0.5 font-mono text-[12px] font-bold tabular-nums ${
                          sentiment.score > 0
                            ? "bg-[#DCFCE7] text-[#15803D] dark:bg-[#123322] dark:text-[#6EE7B7]"
                            : sentiment.score < 0
                              ? "bg-[#FEE2E2] text-[#B91C1C] dark:bg-[#3A161A] dark:text-[#FCA5A5]"
                              : "bg-[#EAEAE6] text-[#52525B] dark:bg-[#1F232C] dark:text-[#A1A1AA]"
                        }`}
                        title={`Net community score (${sentiment.up} likes − ${sentiment.down} dislikes)`}
                      >
                        {formatSignedScore(sentiment.score)}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={reactBusy}
                        onClick={() => void handleProposalReact(1)}
                        title={
                          walletSession
                            ? "Thumbs up this proposal (off-chain, no reputation required)"
                            : "Connect Honeypot wallet to like this proposal"
                        }
                        className={`inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12px] font-semibold transition-all active:scale-95 ${
                          sentiment.my_reaction === 1
                            ? "border-[#15803D] bg-[#15803D] text-white dark:border-[#22C55E] dark:bg-[#16A34A]"
                            : "border-[#D4D4CE] bg-white text-[#27272A] hover:border-[#15803D] hover:text-[#15803D] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#E4E4E7] dark:hover:border-[#34D399] dark:hover:text-[#6EE7B7]"
                        }`}
                      >
                        <ThumbsUp
                          className={`h-3.5 w-3.5 ${sentiment.my_reaction === 1 ? "fill-current" : ""}`}
                        />
                        <span className="font-mono tabular-nums">{sentiment.up}</span>
                      </button>

                      <button
                        type="button"
                        disabled={reactBusy}
                        onClick={() => void handleProposalReact(-1)}
                        title={
                          walletSession
                            ? "Thumbs down this proposal (off-chain, no reputation required)"
                            : "Connect Honeypot wallet to dislike this proposal"
                        }
                        className={`inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12px] font-semibold transition-all active:scale-95 ${
                          sentiment.my_reaction === -1
                            ? "border-[#DC2626] bg-[#DC2626] text-white dark:border-[#EF4444] dark:bg-[#DC2626]"
                            : "border-[#D4D4CE] bg-white text-[#27272A] hover:border-[#DC2626] hover:text-[#DC2626] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#E4E4E7] dark:hover:border-[#F87171] dark:hover:text-[#FCA5A5]"
                        }`}
                      >
                        <ThumbsDown
                          className={`h-3.5 w-3.5 ${sentiment.my_reaction === -1 ? "fill-current" : ""}`}
                        />
                        <span className="font-mono tabular-nums">{sentiment.down}</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setReportProposalCategory("phishing");
                          setReportProposalDetails("");
                          setReportProposalFeedback(null);
                          setReportProposalTarget(selected);
                        }}
                        title="Report this proposal (offensive, spam, phishing)"
                        className="inline-flex h-8 items-center gap-1 rounded-full border border-[#D4D4CE] bg-white px-2.5 text-[11.5px] font-medium text-[#71717A] transition-colors hover:border-[#D97706] hover:text-[#B45309] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#9CA3AF] dark:hover:border-[#F59E0B] dark:hover:text-[#FBBF24]"
                      >
                        <Flag className="h-3 w-3" />
                        <span>Report</span>
                      </button>
                    </div>
                  </div>
                  {waitingSignIn && reactBusy && (
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#C7D2FE] bg-[#EEF2FF] px-3 py-2 text-[12px] text-[#3730A3] dark:border-[#312E81] dark:bg-[#1E1B4B]/60 dark:text-[#C7D2FE]">
                      <span>
                        Switch to your connected <strong>Honeypot Wallet</strong> tab to approve the free sign-in message (0 gas) — or click <strong>Reconnect Honeypot</strong> if you reloaded/closed Honeypot (the sign-in prompt will appear automatically right after).
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setReactError(null);
                          onConnectWallet();
                        }}
                        className="inline-flex items-center gap-1 rounded-full bg-[#4F46E5] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#4338CA]"
                      >
                        Reconnect Honeypot
                      </button>
                    </div>
                  )}
                  {reportProposalFeedback && (
                    <div className="mt-2 rounded-md border border-[#D1E7DD] bg-[#F0F9F4] px-3 py-1.5 text-[11.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                      {reportProposalFeedback}
                    </div>
                  )}
                  {reactError && (
                    <div className="mt-2 rounded-md border border-[#F5C2C7] bg-[#FEF2F2] px-3 py-1.5 text-[11.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                      {reactError}
                    </div>
                  )}
                </div>

                {/* Pool 4 Sponsorship Metadata */}
                {selected.poolId === 4 && selected.sponsoredContract && (
                  <div className="rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] p-3 text-[12px] dark:border-[#1E3A2F] dark:bg-[#10241C]">
                    <div className="font-semibold text-[#0F5132] dark:text-[#56D39A]">
                      {isBootstrapApproved(selected) ? "Bootstrap-Approved" : "DAO-Approved"} Smart
                      Contract Sponsorship Grant (Pool 4, Non-Extractable)
                    </div>
                    <div className="mt-1.5 grid grid-cols-1 gap-2 font-mono text-[11.5px] sm:grid-cols-3">
                      <div data-pii="true" className="ph-no-capture">
                        <span className="fs-label block font-sans">Target Contract</span>
                        <a
                          href={`${net.explorerUrl}/contract/${selected.sponsoredContract}`}
                          target="_blank"
                          rel="noreferrer"
                          className="fs-link"
                        >
                          {shortHex(selected.sponsoredContract, 12, 6)}
                        </a>
                      </div>
                      <div>
                        <span className="fs-label block font-sans">Max Fee / Tx</span>
                        {selected.maxFeePerTx ? `${formatFort(selected.maxFeePerTx, 8)} FORT` : "—"}
                      </div>
                      <div>
                        <span className="fs-label block font-sans">Max Spend / Epoch</span>
                        {selected.maxSpendPerEpoch
                          ? `${formatFort(selected.maxSpendPerEpoch, 2)} FORT`
                          : "—"}
                      </div>
                    </div>
                  </div>
                )}

                {/* Per-Grant Vesting Schedule (Pools 1-3) OR Immediate Sponsorship Window (Pool 4) */}
                {selected.poolId === 4 ? (
                  (() => {
                    const sc = snapshot.sponsoredContracts.find(
                      (entry) =>
                        entry.proposalId === selected.id ||
                        (selected.sponsoredContract &&
                          entry.targetContract.toLowerCase() ===
                            selected.sponsoredContract.toLowerCase())
                    );
                    const validityDays = Math.max(
                      1,
                      Math.round(selected.vestingDurationMs / 86_400_000) || 90
                    );
                    const approvedCap = sc?.approvedAllocation ?? selected.requestedAmount;
                    const l1 = computeL1SponsorTelemetry(
                      approvedCap,
                      l1SponsorStatus,
                      sc?.targetContract ?? selected.sponsoredContract,
                      snapshot.chainId
                    );
                    const daoSettledSpent = sc?.spentAmount ?? selected.claimedAmount;
                    const spent =
                      l1 && l1.l1Spent > daoSettledSpent ? l1.l1Spent : daoSettledSpent;
                    const remaining = l1
                      ? l1.l1Remaining
                      : approvedCap > daoSettledSpent
                        ? approvedCap - daoSettledSpent
                        : 0n;
                    const expiresAt =
                      sc?.expiresAt ??
                      (selected.vestingStartAt > 0
                        ? selected.vestingStartAt + validityDays * 86_400_000
                        : 0);
                    return (
                      <div className="space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 dark:border-[#20242C] dark:bg-[#0E1015]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                            Gas Sponsorship Allowance &amp; Validity Window
                          </h3>
                          <span className="font-mono text-[11px] text-[#198754] dark:text-[#56D39A]">
                            Active Immediately · {validityDays}d Validity · Non-Extractable
                          </span>
                        </div>
                        <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                          Pool 4 sponsorship grants activate immediately with no cliff or milestone
                          payouts. Bridging moves this grant&apos;s allocation into a dedicated
                          contract-scoped <code className="font-mono">FIP-103</code> L1 sponsor
                          budget (<code className="font-mono">target_scope == Some(contract)</code>);
                          unspent allowance settles back to Pool 4 on expiry.
                        </p>
                        <div className="grid grid-cols-3 gap-3 border-t border-[#E5E5E0] pt-3 text-[12px] dark:border-[#20242C]">
                          <div>
                            <div className="fs-label">Sponsored Fees Used</div>
                            <div
                              className="font-mono font-semibold tabular-nums"
                              title={
                                l1
                                  ? `L1 contract sponsor gas burned: ${formatFort(l1.l1Spent, 18)} FORT (DAO settled on expiry: ${formatFort(daoSettledSpent, 18)} FORT)`
                                  : `${formatFort(spent, 18)} FORT`
                              }
                            >
                              {formatFortMetric(spent)}
                            </div>
                            {l1 && (
                              <div className="mt-0.5 text-[10.5px] text-[#71717A] dark:text-[#8B949E]">
                                L1 live · {formatFortMetric(l1.l1EpochSpent)} this epoch
                              </div>
                            )}
                          </div>
                          <div>
                            <div className="fs-label">Remaining Cap</div>
                            <div
                              className="font-mono font-semibold text-[#198754] tabular-nums dark:text-[#56D39A]"
                              title={`${formatFort(remaining, 18)} FORT`}
                            >
                              {formatFortRemaining(remaining, approvedCap)}
                            </div>
                          </div>
                          <div>
                            <div className="fs-label">Validity Expires</div>
                            <div className="font-mono font-semibold tabular-nums">
                              {expiresAt > 0
                                ? new Date(expiresAt).toLocaleDateString()
                                : `${validityDays}d from award`}
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })()
                ) : (
                  <div className="space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 dark:border-[#20242C] dark:bg-[#0E1015]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                        Per-Grant Vesting Terms &amp; Milestone Schedule
                      </h3>
                      <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                        {(selected.upfrontBps / 100).toFixed(0)}% Upfront ·{" "}
                        {Math.round(selected.cliffDurationMs / 86_400_000)}d Cliff ·{" "}
                        {Math.round(selected.vestingDurationMs / 86_400_000)}d Linear ·{" "}
                        {selected.approvedMilestones}/{selected.milestoneCount} Milestones
                      </span>
                    </div>

                    <VestingChart
                      totalAmountWei={selected.requestedAmount}
                      upfrontBps={selected.upfrontBps}
                      cliffDays={Math.round(selected.cliffDurationMs / 86_400_000)}
                      vestingDays={Math.round(selected.vestingDurationMs / 86_400_000)}
                      milestoneCount={selected.milestoneCount}
                      approvedMilestones={selected.approvedMilestones}
                      startTimeMs={selected.vestingStartAt || undefined}
                      nowMs={snapshot.blockTimestampMs}
                      claimedAmountWei={selected.claimedAmount}
                    />

                    <div className="grid grid-cols-3 gap-3 border-t border-[#E5E5E0] pt-3 text-[12px] dark:border-[#20242C]">
                      <div>
                        <div className="fs-label">Claimed to Honeypot</div>
                        <div className="font-mono font-semibold tabular-nums">
                          {formatFort(selected.claimedAmount, 2)} FORT
                        </div>
                      </div>
                      <div>
                        <div className="fs-label">Claimable Right Now</div>
                        <div className="font-mono font-semibold text-[#198754] tabular-nums dark:text-[#56D39A]">
                          {formatFort(selected.claimableNow, 2)} FORT
                        </div>
                      </div>
                      <div>
                        <div className="fs-label">Remaining Locked</div>
                        <div className="font-mono font-semibold tabular-nums">
                          {formatFort(
                            selected.requestedAmount > selected.claimedAmount
                              ? selected.requestedAmount - selected.claimedAmount
                              : 0n,
                            2
                          )}{" "}
                          FORT
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Governance Approval / Reputation-Weighted Vote Tally */}
                {isBootstrapApproved(selected) ? (
                  <div className="space-y-2 rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] px-3.5 py-3 text-[12px] dark:border-[#31255A] dark:bg-[#19152B]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                        <Award className="h-3.5 w-3.5 shrink-0" />
                        Approved by Bootstrap Grant Authority
                      </span>
                      <span className="font-mono text-[11px] text-[#6D28D9] dark:text-[#A78BFA]">
                        authorityAwardGrant()
                        {selected.vestingStartAt > 0
                          ? ` · ${new Date(selected.vestingStartAt).toLocaleDateString()}`
                          : ""}
                      </span>
                    </div>
                    <p className="leading-relaxed text-[#5B21B6]/90 dark:text-[#C4B5FD]/80">
                      Ratified directly by the Initial Grant Authority during bootstrap mode rather
                      than through a community reputation vote and timelock.
                    </p>
                    {selected.voterCount > 0 && (
                      <div className="flex flex-wrap gap-4 border-t border-[#DDD6FE] pt-2 font-mono text-[11px] text-[#5B21B6] dark:border-[#31255A] dark:text-[#A78BFA]">
                        <span>Pre-ratification votes ({selected.voterCount}):</span>
                        <span>YES: {selected.yesWeight.toLocaleString()}</span>
                        <span>NO: {selected.noWeight.toLocaleString()}</span>
                        <span>ABSTAIN: {selected.abstainWeight.toLocaleString()}</span>
                      </div>
                    )}
                  </div>
                ) : (
                <div className="space-y-2">
                  {(() => {
                    const totalCast = selected.yesWeight + selected.noWeight + selected.abstainWeight;
                    const dec = selected.yesWeight + selected.noWeight;
                    const yesPct = dec > 0n ? Number((selected.yesWeight * 100n) / dec) : 0;
                    const quorumPct =
                      snapshot.totalActiveVotingPower > 0n
                        ? Math.min(100, Number((totalCast * 100n) / snapshot.totalActiveVotingPower))
                        : 0;
                    const vetoPct =
                      snapshot.totalActiveVotingPower > 0n
                        ? Math.min(
                            100,
                            Number((selected.vetoWeight * 100n) / snapshot.totalActiveVotingPower)
                          )
                        : 0;
                    return (
                      <>
                        <div className="flex flex-wrap items-center justify-between text-[12px]">
                          <span className="font-semibold text-[#111113] dark:text-white">
                            Reputation-Weighted Tally ({selected.voterCount} voters)
                          </span>
                          <span className="font-mono text-[11.5px] text-[#71717A] tabular-nums dark:text-[#8B949E]">
                            Quorum: {quorumPct}% / {(snapshot.quorumBps / 100).toFixed(0)}%, Approval:{" "}
                            {yesPct}% / &gt;{(snapshot.approvalBps / 100).toFixed(0)}%
                          </span>
                        </div>
                        <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#1E222A]">
                          <div style={{ width: `${yesPct}%` }} className="bg-[#198754]" />
                          <div
                            style={{ width: `${dec > 0n ? 100 - yesPct : 0}%` }}
                            className="bg-[#DC3545]"
                          />
                        </div>
                        <div className="flex flex-wrap justify-between font-mono text-[11.5px] tabular-nums">
                          <span className="text-[#198754] dark:text-[#56D39A]">
                            YES: {selected.yesWeight.toLocaleString()}
                          </span>
                          <span className="text-[#DC3545] dark:text-[#F87171]">
                            NO: {selected.noWeight.toLocaleString()}
                          </span>
                          <span className="text-[#71717A] dark:text-[#8B949E]">
                            ABSTAIN: {selected.abstainWeight.toLocaleString()}
                          </span>
                          {selected.status === 2 && (
                            <span className="text-[#D97706] dark:text-[#FBBF24]">
                              VETO: {vetoPct}% / 33.34%
                            </span>
                          )}
                        </div>
                      </>
                    );
                  })()}
                </div>
                )}

                {/* Honeypot Interactive Governance & Payout Actions */}
                <div className="space-y-3 border-t border-[#E5E5E0] pt-3.5 dark:border-[#20242C]">
                  {!walletSession && (
                    <div className="flex items-start gap-2.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] px-3 py-2.5 text-[12px] leading-relaxed text-[#4B5563] dark:border-[#23272F] dark:bg-[#171A21] dark:text-[#9CA3AF]">
                      <Wallet className="mt-0.5 h-4 w-4 shrink-0 text-[#4E2A9E]" />
                      <span>
                        Connect your <strong>Honeypot Wallet</strong> in the header to cast
                        reputation votes, approve milestones, or claim shielded vested FORT payouts.
                      </span>
                    </div>
                  )}

                  {walletSession && selected.status === 1 && !canVote && (
                    <div className="flex items-start gap-2.5 rounded-lg border border-[#F5D08A] bg-[#FFFBEB] px-3 py-2.5 text-[12px] leading-relaxed text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                      <span>
                        Your connected Honeypot wallet currently has{" "}
                        <strong>0 voting reputation</strong>. Register on the Reputation tab and
                        request initial testnet reputation from Grexie (Initial Grant Authority) or
                        operate verified storage sectors to vote.
                      </span>
                    </div>
                  )}

                  {selected.status === 1 &&
                    (recommendedVote === "yes" ||
                      recommendedVote === "no" ||
                      recommendedVote === "abstain") && (
                      <div className="flex items-start gap-2 rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] px-3 py-2 text-[12px] text-[#4E2A9E] dark:border-[#31255A] dark:bg-[#19152B] dark:text-[#C4B5FD]">
                        <span>
                          Prefilled vote link recommends{" "}
                          <strong className="uppercase">{recommendedVote}</strong>. Review the
                          specification and sign via Honeypot Passkey if you agree.
                        </span>
                      </div>
                    )}

                  <div className="flex flex-wrap gap-2">
                    {selected.status === 1 && (
                      <>
                        <button
                          type="button"
                          disabled={!walletSession || !canVote || Boolean(busyAction)}
                          onClick={() =>
                            runAction("Vote YES", encodeCastVoteCalldata(selected.id, 1))
                          }
                          className={`fs-btn-emerald ${
                            recommendedVote === "yes" ? "ring-2 ring-[#4E2A9E] ring-offset-1" : ""
                          }`}
                        >
                          <ThumbsUp className="h-3.5 w-3.5" />
                          Vote YES (Honeypot)
                        </button>
                        <button
                          type="button"
                          disabled={!walletSession || !canVote || Boolean(busyAction)}
                          onClick={() =>
                            runAction("Vote NO", encodeCastVoteCalldata(selected.id, 2))
                          }
                          className={`fs-btn-danger ${
                            recommendedVote === "no" ? "ring-2 ring-[#4E2A9E] ring-offset-1" : ""
                          }`}
                        >
                          <ThumbsDown className="h-3.5 w-3.5" />
                          Vote NO
                        </button>
                        <button
                          type="button"
                          disabled={!walletSession || !canVote || Boolean(busyAction)}
                          onClick={() =>
                            runAction("Vote ABSTAIN", encodeCastVoteCalldata(selected.id, 3))
                          }
                          className={`fs-btn-secondary ${
                            recommendedVote === "abstain"
                              ? "ring-2 ring-[#4E2A9E] ring-offset-1"
                              : ""
                          }`}
                        >
                          Abstain
                        </button>
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() =>
                            runAction(
                              "Queue Proposal",
                              encodeSimpleProposalActionCalldata("queueProposal(u64)", selected.id)
                            )
                          }
                          className="fs-btn-secondary"
                        >
                          <Clock className="h-3.5 w-3.5" />
                          Close &amp; Queue
                        </button>
                      </>
                    )}

                    {selected.status === 2 && (
                      <>
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() =>
                            runAction(
                              "Finalize & Award Grant",
                              encodeSimpleProposalActionCalldata("finalizeAndAward(u64)", selected.id)
                            )
                          }
                          className="fs-btn-primary"
                        >
                          <Award className="h-3.5 w-3.5" />
                          Finalize After Timelock
                        </button>
                        <button
                          type="button"
                          disabled={!walletSession || !canVote || Boolean(busyAction)}
                          onClick={() =>
                            runAction(
                              "Cast >1/3 Veto",
                              encodeSimpleProposalActionCalldata("vetoProposal(u64)", selected.id)
                            )
                          }
                          className="fs-btn-danger"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Emergency Veto (&gt;1/3)
                        </button>
                      </>
                    )}

                    {isAuthority &&
                      snapshot.bootstrapMode &&
                      (selected.status === 1 || selected.status === 2) && (
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() =>
                            runAction(
                              "Grexie Authority Award",
                              encodeSimpleProposalActionCalldata(
                                "authorityAwardGrant(u64)",
                                selected.id
                              )
                            )
                          }
                          className="fs-btn-secondary"
                          title={
                            isAuthority
                              ? "Ratify and award grant as Grexie Initial Grant Authority"
                              : "Requires connected Grexie Initial Grant Authority wallet"
                          }
                        >
                          <Award className="h-3.5 w-3.5 text-[#4E2A9E]" />
                          Ratify Award (Authority)
                        </button>
                      )}

                    {selected.status === 3 && (
                      <>
                        {selected.poolId !== 4 && (
                          <button
                            type="button"
                            disabled={
                              !walletSession ||
                              selected.claimableNow <= 0n ||
                              Boolean(busyAction)
                            }
                            onClick={() => {
                              const claim = encodeClaimGrantVestedCalldata(
                                selected.id,
                                selected.claimableNow
                              );
                              void runAction(
                                "Claim Vested Grant to Honeypot",
                                claim.dataHex,
                                claim.payoutSlots
                              );
                            }}
                            className="ph-no-capture fs-btn-emerald"
                            data-pii="true"
                            title={
                              isRecipient
                                ? "Seal a confidential OS-CSPRNG ML-KEM-1024 shielded FORT output directly in Honeypot"
                                : "Callable by the grant recipient wallet"
                            }
                          >
                            <Wallet className="h-3.5 w-3.5" />
                            Claim {formatFort(selected.claimableNow, 2)} FORT to Honeypot
                          </button>
                        )}
                        {selected.poolId !== 4 &&
                          selected.approvedMilestones < selected.milestoneCount && (
                          <button
                            type="button"
                            disabled={
                              !walletSession ||
                              (!isAuthority && !isReviewer) ||
                              Boolean(busyAction)
                            }
                            onClick={() =>
                              runAction(
                                "Approve Next Milestone",
                                encodeSimpleProposalActionCalldata(
                                  "approveMilestone(u64)",
                                  selected.id
                                )
                              )
                            }
                            className="fs-btn-secondary"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5 text-[#198754]" />
                            Approve Milestone {selected.approvedMilestones + 1}/
                            {selected.milestoneCount}
                          </button>
                        )}
                        {isAuthority && (
                          <button
                            type="button"
                            disabled={!walletSession || Boolean(busyAction)}
                            onClick={() => {
                              setRevokeAsFraud(false);
                              setRevokeTarget(selected);
                            }}
                            data-pii="true"
                            className="ph-no-capture fs-btn-danger"
                          >
                            <Ban className="h-3.5 w-3.5" />
                            Revoke &amp; Clawback
                          </button>
                        )}
                      </>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <CommentsFeed
              chainId={snapshot.chainId}
              proposal={selected}
              snapshot={snapshot}
              comments={comments}
              hiddenReportedCount={hiddenReportedCount}
              loading={discussionLoading}
              walletSession={walletSession}
              myParticipant={myParticipant}
              isBootstrapAuthority={
                snapshot.bootstrapMode &&
                isGrantAuthorityCaller(myCallerTag, snapshot.grantAuthority)
              }
              onConnectWallet={onConnectWallet}
              onCommentsChange={(next) => {
                setComments(next);
                setSummaries((prev) => ({
                  ...prev,
                  [selected.id]: {
                    comment_count: next.length,
                    up: prev[selected.id]?.up ?? sentiment.up,
                    down: prev[selected.id]?.down ?? sentiment.down,
                    score: prev[selected.id]?.score ?? sentiment.score,
                    my_reaction: prev[selected.id]?.my_reaction ?? sentiment.my_reaction,
                  },
                }));
              }}
              onDiscussionAuthenticated={(tok) => setDiscussionToken(tok)}
              onOpenExternalLink={(url, source) => setExternalLinkWarning({ url, source })}
              onModerationChanged={() => {
                void fetchProposalDiscussion(snapshot.chainId, selected.id, discussionToken).then(
                  (d) => {
                    setComments(d.comments);
                    setHiddenReportedCount(d.hidden_reported_count);
                    setSentiment(d.sentiment);
                  }
                );
                const ids = snapshot.proposals.map((p) => p.id);
                if (ids.length > 0) {
                  void fetchProposalsDiscussionSummary(
                    snapshot.chainId,
                    ids,
                    discussionToken
                  ).then((s) => setSummaries(s));
                }
              }}
            />
            </>
          )}
        </div>
      </div>

      {/* Admin Revoke & Clawback Confirmation Modal */}
      {revokeTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="revoke-grant-title"
          onClick={() => {
            if (!busyAction) setRevokeTarget(null);
          }}
        >
          <div
            data-pii="true"
            className="ph-no-capture w-full max-w-md rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-[#DC3545] dark:text-[#F87171]" />
                <h2
                  id="revoke-grant-title"
                  className="text-[14.5px] font-semibold text-[#111113] dark:text-white"
                >
                  Revoke Grant &amp; Clawback
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                disabled={Boolean(busyAction)}
                className="rounded-md p-1 text-[#71717A] transition-colors hover:bg-[#F7F7F5] hover:text-[#111113] dark:hover:bg-[#1E2129] dark:hover:text-white"
                aria-label="Close confirmation"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-5">
              <p className="text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                This will permanently revoke Proposal{" "}
                <strong className="font-mono text-[#111113] dark:text-white">
                  #{revokeTarget.id}
                </strong>{" "}
                and return all remaining unvested/unspent funds back to{" "}
                <strong className="text-[#111113] dark:text-white">
                  Pool {revokeTarget.poolId}
                </strong>
                .
              </p>

              <div className="space-y-2 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 text-[12px] dark:border-[#20242C] dark:bg-[#0E1015]">
                <div className="font-semibold text-[#111113] dark:text-white">
                  {revokeTarget.title}
                </div>
                <div className="flex items-center justify-between text-[#71717A] dark:text-[#8B949E]">
                  <span>Recipient</span>
                  <span className="font-mono text-[#111113] dark:text-[#EAECEF]">
                    {revokeTarget.applicantHandle || shortHex(revokeTarget.recipient, 10, 6)}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[#71717A] dark:text-[#8B949E]">
                  <span>Remaining to claw back</span>
                  <span className="font-mono font-semibold text-[#111113] dark:text-[#EAECEF]">
                    {(() => {
                      const sc =
                        revokeTarget.poolId === 4
                          ? snapshot.sponsoredContracts.find(
                              (entry) =>
                                entry.proposalId === revokeTarget.id ||
                                (revokeTarget.sponsoredContract &&
                                  entry.targetContract.toLowerCase() ===
                                    revokeTarget.sponsoredContract.toLowerCase())
                            )
                          : undefined;
                      const cap = sc?.approvedAllocation ?? revokeTarget.requestedAmount;
                      const used = sc?.spentAmount ?? revokeTarget.claimedAmount;
                      const rem = cap > used ? cap - used : 0n;
                      return `${formatFort(rem, 2)} FORT`;
                    })()}
                  </span>
                </div>
              </div>

              <label
                className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors ${
                  revokeAsFraud
                    ? "border-[#F5C2C7] bg-[#FEF2F2] dark:border-[#5C2029] dark:bg-[#2A1216]"
                    : "border-[#E5E5E0] bg-white hover:bg-[#FAFAF8] dark:border-[#262932] dark:bg-[#15171C] dark:hover:bg-[#191C23]"
                }`}
              >
                <input
                  type="checkbox"
                  checked={revokeAsFraud}
                  onChange={(e) => setRevokeAsFraud(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-[#DC3545]"
                />
                <span className="space-y-0.5 text-[12px]">
                  <span className="block font-semibold text-[#111113] dark:text-white">
                    Specify as fraud (permanent fraud slash)
                  </span>
                  <span className="block leading-relaxed text-[#71717A] dark:text-[#9CA3AF]">
                    Permanently zeroes the recipient&apos;s grant delivery reputation (
                    <code className="font-mono">R_grant</code>) and voting standing on-chain.
                    Leave unchecked for a standard non-fraud revocation and clawback.
                  </span>
                </span>
              </label>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                disabled={Boolean(busyAction)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!walletSession || Boolean(busyAction)}
                onClick={() => {
                  const target = revokeTarget;
                  const fraud = revokeAsFraud;
                  setRevokeTarget(null);
                  void runAction(
                    fraud ? "Revoke Grant (Fraud Slash)" : "Revoke & Clawback Grant",
                    encodeRevokeGrantCalldata(target.id, fraud)
                  );
                }}
                className="fs-btn-danger"
              >
                <Ban className="h-3.5 w-3.5" />
                {revokeAsFraud ? "Confirm Fraud Revoke & Slash" : "Confirm Revoke & Clawback"}
              </button>
            </div>
          </div>
        </div>
      )}

      <ExternalLinkWarningModal
        pending={externalLinkWarning}
        onClose={() => setExternalLinkWarning(null)}
      />

      {/* Public Report Proposal Modal (Anyone Can Click) */}
      {reportProposalTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
          onClick={() => !reportProposalBusy && setReportProposalTarget(null)}
        >
          <div
            className="w-full max-w-md overflow-hidden rounded-xl border border-[#E5E5E0] bg-white shadow-2xl dark:border-[#242934] dark:bg-[#13161C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
                <Flag className="h-4 w-4 shrink-0" />
                <span>Report Proposal #{reportProposalTarget.id}</span>
              </div>
              <button
                type="button"
                disabled={reportProposalBusy}
                onClick={() => setReportProposalTarget(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F5F5F2] dark:hover:bg-[#1D212B]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 px-5 py-4 text-[12.5px] text-[#3F3F46] dark:text-[#D4D4D8]">
              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 text-[12px] font-medium text-[#111113] dark:border-[#242934] dark:bg-[#0D0F14] dark:text-white">
                {reportProposalTarget.title}
              </div>
              <div>
                <div className="fs-label mb-1.5">Reason for reporting</div>
                <div className="grid grid-cols-1 gap-1.5">
                  {(
                    [
                      { id: "phishing", label: "Phishing / Malicious Link" },
                      { id: "spam", label: "Spam / Unsolicited Promotion" },
                      { id: "offensive", label: "Offensive / Harassment / Hate" },
                      { id: "scam", label: "Scam / Impersonation / Fraud" },
                      { id: "other", label: "Other" },
                    ] as const
                  ).map((opt) => (
                    <label
                      key={opt.id}
                      className={`flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 text-[12.5px] transition-colors ${
                        reportProposalCategory === opt.id
                          ? "border-[#4E2A9E] bg-[#F5F3FF] font-medium text-[#111113] dark:border-[#7C3AED] dark:bg-[#221A3B] dark:text-white"
                          : "border-[#E5E5E0] hover:bg-[#FAFAF8] dark:border-[#242934] dark:hover:bg-[#171A21]"
                      }`}
                    >
                      <input
                        type="radio"
                        name="report-proposal-category"
                        checked={reportProposalCategory === opt.id}
                        onChange={() => setReportProposalCategory(opt.id)}
                        className="accent-[#4E2A9E]"
                      />
                      <span>{opt.label}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div>
                <label className="fs-label mb-1 block">Additional details (optional)</label>
                <textarea
                  value={reportProposalDetails}
                  onChange={(e) => setReportProposalDetails(e.target.value)}
                  rows={2}
                  maxLength={500}
                  placeholder="Optional context for moderators…"
                  className="fs-input w-full resize-y py-1.5 text-[12.5px]"
                />
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={reportProposalBusy}
                onClick={() => setReportProposalTarget(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={reportProposalBusy}
                onClick={async () => {
                  setReportProposalBusy(true);
                  setReactError(null);
                  try {
                    const res = await submitContentReport({
                      chainId: snapshot.chainId,
                      proposalId: reportProposalTarget.id,
                      category: reportProposalCategory,
                      details: reportProposalDetails.trim(),
                      token: discussionToken,
                    });
                    setReportProposalFeedback(
                      res.duplicate
                        ? res.message || "You have already reported this proposal."
                        : "Proposal report submitted — moderators have been notified."
                    );
                    setReportProposalTarget(null);
                  } catch (e: unknown) {
                    console.error("[grants:proposals] submitContentReport failed", formatErrorDetails(e));
                    setReactError(
                      e instanceof Error ? e.message : "Could not submit proposal report."
                    );
                  } finally {
                    setReportProposalBusy(false);
                  }
                }}
                className="fs-btn-primary inline-flex items-center gap-1.5"
              >
                <Flag className="h-3.5 w-3.5" />
                {reportProposalBusy ? "Submitting…" : "Submit Report"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
