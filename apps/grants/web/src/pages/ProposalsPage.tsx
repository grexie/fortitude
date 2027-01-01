import React, { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Award,
  Ban,
  CheckCircle2,
  Clock,
  Cpu,
  ExternalLink,
  FilePlus2,
  Flag,
  Lock,
  MessageCircle,
  RefreshCcw,
  ShieldAlert,
  ShieldCheck,
  Split,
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
  BUG_BOUNTY_PORTAL_URL,
  BUG_BOUNTY_PROXY_ADDRESS,
  DAO_POOLS,
  NETWORKS,
  type DaoStateSnapshot,
  type GrantProposal,
  type L1SponsorStatus,
  type MilestoneBondState,
  type ParticipantRecord,
  type PoolId,
  type ProposalPoolId,
} from "../api/types";
import {
  type BootstrapDisclosureInput,
  computeL1SponsorTelemetry,
  computeSplitPayout,
  formatCountdown,
  formatFort,
  formatFortMetric,
  formatFortRemaining,
  isValidFortAddress,
  parseFortToWei,
  shortHex,
  validateBootstrapDisclosure,
} from "../codec/fip4";
import {
  encodeAdvanceMilestoneSnapshotCalldata,
  encodeAdvanceProposalSnapshotCalldata,
  encodeAdvanceProposalTallyCalldata,
  encodeAuthorityAwardGrantCalldata,
  encodeAuthorityVetoProposalCalldata,
  encodeCastVoteCalldata,
  encodeClaimChallengeBondRefundCalldata,
  encodeClaimGrantVestedCalldata,
  encodeExpireProposalCalldata,
  encodeFinalizeMilestoneCalldata,
  encodeProposeBountyTopUpCalldata,
  encodeProposeGovActionCalldata,
  encodeReclaimExpiredGrantCalldata,
  encodeRevokeGrantCalldata,
  encodeSimpleProposalActionCalldata,
  encodeVoteRevokeGrantCalldata,
  fetchMilestoneBondState,
  fetchProposalsRange,
  isGrantAuthorityCaller,
} from "../api/daoClient";
import { BootstrapActionsPanel } from "../components/BootstrapActionsPanel";
import { BootstrapDisclosureFields } from "../components/BootstrapDisclosureFields";
import { CommentsFeed } from "../components/CommentsFeed";
import {
  ExternalLinkWarningModal,
  parseSafeHttpUrl,
  type PendingExternalLink,
} from "../components/ExternalLinkGuard";
import { CopyButton, PoolBadge, StatusPill } from "../components/StatusPill";
import { VestingChart } from "../components/VestingChart";
import {
  HONEYPOT_ORIGIN,
  type HoneypotPayoutSlotSpec,
  type HoneypotSession,
} from "../wallet/honeypot";

const DAY_MS = 86_400_000;
const WEEK_MS = 7 * DAY_MS;
const EXEC_DEADLINE_MS = 14 * DAY_MS;

const EMPTY_DISCLOSURE: BootstrapDisclosureInput = {
  targetName: "",
  reason: "",
  rationaleUrl: "",
  rationaleHash: "",
};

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
  const activeTab = searchParams.get("tab") === "bootstrap" ? "bootstrap" : "proposals";

  const initialPoolParam = searchParams.get("pool");
  const initialStatusParam = Number(searchParams.get("status") || 0);
  const recommendedVote = (searchParams.get("vote") || "").toLowerCase();
  const [poolFilter, setPoolFilter] = useState<ProposalPoolId | -1>(() => {
    if (initialPoolParam === "0") return 0;
    const n = Number(initialPoolParam || -1);
    return n >= 1 && n <= 4 ? (n as PoolId) : -1;
  });
  const [statusFilter, setStatusFilter] = useState<number>(
    initialStatusParam >= 1 && initialStatusParam <= 7 ? initialStatusParam : 0
  );
  const [textQuery, setTextQuery] = useState<string>(searchParams.get("q") || "");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [txResult, setTxResult] = useState<{ label: string; hash: string } | null>(null);
  const [txError, setTxError] = useState<string | null>(null);

  // G1 Bootstrap 4-field disclosure modals (Award, Revoke, Authority Veto)
  const [awardModalTarget, setAwardModalTarget] = useState<GrantProposal | null>(null);
  const [awardDisclosure, setAwardDisclosure] =
    useState<BootstrapDisclosureInput>(EMPTY_DISCLOSURE);
  const [revokeTarget, setRevokeTarget] = useState<GrantProposal | null>(null);
  const [revokeAsFraud, setRevokeAsFraud] = useState<boolean>(false);
  const [revokeDisclosure, setRevokeDisclosure] =
    useState<BootstrapDisclosureInput>(EMPTY_DISCLOSURE);
  const [authVetoTarget, setAuthVetoTarget] = useState<GrantProposal | null>(null);
  const [authVetoReason, setAuthVetoReason] = useState("");

  // P0-3 Propose DAO Upgrade (k=5) / Freeze (k=6) modal
  const [upgradeModalOpen, setUpgradeModalOpen] = useState(false);
  const [upgradeKind, setUpgradeKind] = useState<5 | 6>(5);
  const [upgradeTargetAddr, setUpgradeTargetAddr] = useState("");

  // FIP-120 Voluntary One-Way Bug Bounty Top-Up (proposeBountyTopUp, k=8) modal
  const [bountyTopUpModalOpen, setBountyTopUpModalOpen] = useState(false);
  const [bountyTopUpPool, setBountyTopUpPool] = useState<1 | 2 | 3>(3);
  const [bountyTopUpAmount, setBountyTopUpAmount] = useState("25000");
  const [bountyTopUpBucket, setBountyTopUpBucket] = useState<0 | 1>(1);

  // G4 Milestone bond inspector state
  const [msBondIdx, setMsBondIdx] = useState<number>(0);
  const [msBondState, setMsBondState] = useState<MilestoneBondState | null>(null);
  const [msBondLoading, setMsBondLoading] = useState(false);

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
        handleByTag,
        snapshot.proxyStatus,
        snapshot.bugBountyProxy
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
      if (poolFilter !== -1 && p.poolId !== poolFilter) return false;
      if (statusFilter !== 0 && p.status !== statusFilter) return false;
      if (q) {
        const hay = `${p.id} ${p.title} ${p.applicantHandle || ""} ${p.applicant} ${p.govTargetAddress || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allProposals, poolFilter, statusFilter, textQuery]);

  const selectedId = Number(searchParams.get("id") || filtered[0]?.id || 0);
  const selected: GrantProposal | undefined =
    allProposals.find((p) => p.id === selectedId) ?? filtered[0];

  // Reset selected milestone index to current milestone whenever selected grant changes
  useEffect(() => {
    if (!selected || selected.poolId === 0 || selected.poolId === 4) {
      setMsBondIdx(0);
      setMsBondState(null);
      return;
    }
    const defaultIdx =
      selected.milestoneCount > 0
        ? Math.min(selected.approvedMilestones, selected.milestoneCount - 1)
        : 0;
    setMsBondIdx(defaultIdx);
  }, [selected?.id, selected?.approvedMilestones, selected?.milestoneCount, selected?.poolId]);

  // Fetch live G4 milestone bond state (`getMilestoneBondState(grantId, msIdx, challenger)`)
  useEffect(() => {
    let active = true;
    if (
      !selected ||
      selected.poolId === 0 ||
      selected.poolId === 4 ||
      selected.status < 3 ||
      !snapshot.daoContract
    ) {
      setMsBondState(null);
      return;
    }
    setMsBondLoading(true);
    void fetchMilestoneBondState(
      snapshot.chainId,
      snapshot.daoContract,
      selected.id,
      msBondIdx,
      myCallerTag ?? myParticipant?.callerTag
    )
      .then((res) => {
        if (active) setMsBondState(res);
      })
      .finally(() => {
        if (active) setMsBondLoading(false);
      });
    return () => {
      active = false;
    };
  }, [
    snapshot.chainId,
    snapshot.daoContract,
    snapshot.blockHeight,
    selected?.id,
    selected?.poolId,
    selected?.status,
    msBondIdx,
    myCallerTag,
    myParticipant?.callerTag,
  ]);

  const proposalIdsKey = useMemo(() => allProposals.map((p) => p.id).join(","), [allProposals]);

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
        console.error(
          "[grants:proposals] fetchProposalsDiscussionSummary failed",
          formatErrorDetails(e)
        );
      });
    return () => {
      active = false;
    };
  }, [snapshot.chainId, proposalIdsKey, discussionToken]);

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
  const isBootstrapActive = Boolean(snapshot.bootstrapMode && !snapshot.bootstrapRetired);
  const isReviewer = Boolean(myParticipant && myParticipant.reviewerBps >= 5000);
  const canVote = Boolean(myParticipant && myParticipant.votingPower > 0n);
  const isRecipient = Boolean(
    selected &&
      myParticipant &&
      myParticipant.callerTag.toLowerCase() === selected.recipient.toLowerCase()
  );

  const awardDisclosureCheck = useMemo(
    () => validateBootstrapDisclosure(awardDisclosure),
    [awardDisclosure]
  );
  const revokeDisclosureCheck = useMemo(
    () => validateBootstrapDisclosure(revokeDisclosure),
    [revokeDisclosure]
  );

  const runAction = async (
    label: string,
    dataHex: string,
    payoutSlots?: HoneypotPayoutSlotSpec[],
    attachedValueWei = 0n
  ) => {
    setTxError(null);
    setTxResult(null);
    setBusyAction(label);
    try {
      const hash = await onExecuteTx(label, dataHex, attachedValueWei, payoutSlots);
      if (hash) setTxResult({ label, hash });
    } catch (e: unknown) {
      console.error(`[grants:proposals] ${label} failed`, formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Transaction failed");
    } finally {
      setBusyAction(null);
    }
  };

  const isBootstrapApproved = (p: GrantProposal): boolean =>
    p.poolId !== 0 &&
    (p.status === 3 || p.status === 4 || p.status === 7) &&
    (p.timelockEta === 0 || (p.vestingStartAt > 0 && p.vestingStartAt < p.timelockEta));

  const net = NETWORKS[snapshot.chainId];
  const nowMs = snapshot.blockTimestampMs;
  const pendingBootstrapCount = (snapshot.bootstrapActions ?? []).filter(
    (a) => a.state === 1 && a.alive
  ).length;

  return (
    <div className="space-y-4">
      {/* Subpage Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div>
          <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[#111113] dark:text-white">
            Grant Proposals, DAO Upgrades &amp; Bootstrap Disclosures
          </h1>
          <p className="mt-0.5 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Deterministic paged voting (G2), delayed-execution veto renewals (G3), bonded milestone
            disputes (G4), and commit-pinned bootstrap actions (G1) on {net.badge}.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!walletSession || !canVote || Boolean(busyAction)}
            onClick={() => {
              setBountyTopUpPool(3);
              setBountyTopUpAmount("25000");
              setBountyTopUpBucket(snapshot.chainId === 4314 ? 0 : 1);
              setBountyTopUpModalOpen(true);
            }}
            className="fs-btn-secondary text-[12px]"
            title="Propose a voluntary one-way DAO pool top-up into FortitudeBugBountyProxy (proposeBountyTopUp, k=8)"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-[#D97706]" />
            Propose Bounty Top-Up
          </button>
          {snapshot.proxyStatus?.implementation && !snapshot.proxyStatus.isFrozen && (
            <button
              type="button"
              disabled={!walletSession || !canVote || Boolean(busyAction)}
              onClick={() => {
                setUpgradeKind(5);
                setUpgradeTargetAddr("");
                setUpgradeModalOpen(true);
              }}
              className="fs-btn-secondary text-[12px]"
              title="Propose a Tier 4 DAO Upgrade (k=5) or Permanent Implementation Freeze (k=6)"
            >
              <Cpu className="h-3.5 w-3.5" />
              Propose Upgrade / Freeze
            </button>
          )}
          <Link to="/apply" className="fs-btn-primary">
            <FilePlus2 className="h-3.5 w-3.5" />
            New Proposal
          </Link>
        </div>
      </div>

      {/* Primary View Tabs: Proposals & Upgrades | Bootstrap Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-0.5 dark:border-[#262932] dark:bg-[#15171C]">
          <button
            type="button"
            onClick={() => {
              const next = new URLSearchParams(searchParams);
              next.delete("tab");
              setSearchParams(next);
            }}
            className={`rounded-md px-3.5 py-1.5 text-[12.5px] font-semibold transition-colors ${
              activeTab === "proposals"
                ? "bg-white text-[#111113] shadow-xs dark:bg-[#222631] dark:text-white"
                : "text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
            }`}
          >
            Proposals &amp; Upgrades ({allProposals.length})
          </button>
          <button
            type="button"
            onClick={() => {
              const next = new URLSearchParams(searchParams);
              next.set("tab", "bootstrap");
              setSearchParams(next);
            }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-[12.5px] font-semibold transition-colors ${
              activeTab === "bootstrap"
                ? "bg-white text-[#111113] shadow-xs dark:bg-[#222631] dark:text-white"
                : "text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
            }`}
          >
            <span>Bootstrap Actions ({snapshot.bootstrapActionCount ?? 0})</span>
            {pendingBootstrapCount > 0 && (
              <span className="rounded-full bg-[#D97706] px-1.5 py-0.2 font-mono text-[10px] font-bold text-white">
                {pendingBootstrapCount}
              </span>
            )}
          </button>
        </div>

        {activeTab === "proposals" && (
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={textQuery}
              onChange={(e) => setTextQuery(e.target.value)}
              placeholder="Filter proposals…"
              className="fs-input h-[34px] w-44 py-0 text-[12.5px]"
            />
            <select
              value={poolFilter}
              onChange={(e) => setPoolFilter(Number(e.target.value) as ProposalPoolId | -1)}
              className="fs-select h-[34px] w-auto py-0 text-[12.5px]"
            >
              <option value={-1}>All Pools &amp; Gov</option>
              <option value={0}>DAO Governance / Upgrades</option>
              {DAO_POOLS.map((p) => (
                <option key={p.id} value={p.id}>
                  Pool {p.id}: {p.shortName}
                </option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(Number(e.target.value))}
              className="fs-select h-[34px] w-auto py-0 text-[12.5px]"
            >
              <option value={0}>All Statuses</option>
              <option value={1}>Voting Open</option>
              <option value={2}>Timelock Queued</option>
              <option value={3}>Awarded</option>
              <option value={4}>Completed / Executed</option>
              <option value={5}>Rejected / Expired</option>
              <option value={6}>Vetoed</option>
              <option value={7}>Revoked</option>
            </select>
          </div>
        )}
      </div>

      {/* Live DAO Proxy Upgrade / Freeze Status Banner */}
      {snapshot.proxyStatus &&
        (snapshot.proxyStatus.isFrozen || snapshot.proxyStatus.pendingImplementation) && (
          <div
            className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-[12.5px] ${
              snapshot.proxyStatus.isFrozen
                ? "border-[#F5C2C7] bg-[#FEF2F2] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]"
                : "border-[#F5D08A] bg-[#FFFBEB] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]"
            }`}
          >
            <div className="flex items-center gap-2">
              {snapshot.proxyStatus.isFrozen ? (
                <Lock className="h-4 w-4 shrink-0" />
              ) : (
                <Cpu className="h-4 w-4 shrink-0" />
              )}
              <span>
                {snapshot.proxyStatus.isFrozen ? (
                  <>
                    <strong>DAO Implementation Permanently Frozen (k=6):</strong> Active
                    implementation{" "}
                    <code className="font-mono">
                      {shortHex(snapshot.proxyStatus.implementation, 12, 8)}
                    </code>{" "}
                    is immutable forever.
                  </>
                ) : (
                  <>
                    <strong>Pending DAO Upgrade / Freeze Timelock:</strong> Target{" "}
                    <code className="font-mono">
                      {shortHex(snapshot.proxyStatus.pendingImplementation, 12, 8)}
                    </code>{" "}
                    (Fixed {snapshot.chainId === 4134 ? "30-day Mainnet" : "1-hour Maranaia"}{" "}
                    timelock · &gt;1/3 non-Grexie public veto enabled).
                  </>
                )}
              </span>
            </div>
            <button
              type="button"
              onClick={() => {
                setPoolFilter(0);
                const next = new URLSearchParams(searchParams);
                next.delete("tab");
                setSearchParams(next);
              }}
              className="font-semibold underline"
            >
              Inspect Governance Proposals →
            </button>
          </div>
        )}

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

      {activeTab === "bootstrap" ? (
        <BootstrapActionsPanel
          snapshot={snapshot}
          walletSession={walletSession}
          myCallerTag={myCallerTag ?? myParticipant?.callerTag ?? null}
          canVote={canVote}
          isAuthority={isAuthority}
          busyAction={busyAction}
          onRunAction={async (label, dataHex) => {
            await runAction(label, dataHex);
          }}
          onOpenExternalLink={(url, source) => setExternalLinkWarning({ url, source })}
        />
      ) : (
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
                  <p>No proposals match this filter yet.</p>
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
                          <PoolBadge poolId={p.poolId} govKindHint={p.govKindHint} />
                        </div>
                        <div className="flex items-center gap-1.5">
                          {p.grantStatus?.revokeFrozen && (
                            <span className="fs-pill-red">Claims Frozen</span>
                          )}
                          {isBootstrapApproved(p) && (
                            <span className="fs-pill-purple">Bootstrap</span>
                          )}
                          <StatusPill
                            status={p.status}
                            poolId={p.poolId}
                            isExpired={p.isExpired}
                          />
                        </div>
                      </div>
                      <div className="mt-1.5 text-[13px] font-semibold text-[#111113] dark:text-white">
                        {p.title}
                      </div>
                      <div className="mt-1 flex items-center justify-between gap-2 text-[12px] text-[#71717A] dark:text-[#8B949E]">
                        <span data-pii="true" className="ph-no-capture truncate">
                          {p.poolId === 0 && p.govTargetAddress
                            ? shortHex(p.govTargetAddress, 10, 6)
                            : p.applicantHandle || shortHex(p.applicant, 8, 6)}
                          {p.voterCount > 0
                            ? ` · ${p.voterCount} on-chain vote${p.voterCount === 1 ? "" : "s"}`
                            : ""}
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
                            {p.poolId === 0
                              ? p.govKindHint === "bounty_top_up"
                                ? `${formatFort(p.requestedAmount, 0)} FORT`
                                : p.govKindHint === "freeze"
                                  ? "k=6 Freeze"
                                  : p.govKindHint === "upgrade"
                                    ? "k=5 Upgrade"
                                    : p.govKindHint === "milestone_dispute"
                                      ? "k=3 Dispute"
                                      : "Governance"
                              : `${formatFort(p.requestedAmount, 0)} FORT`}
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

          {/* Right: Selected Proposal Inspector, Tally, Upgrades, Milestone Bonds & Discussion */}
          <div className="space-y-4 lg:col-span-7">
            {!selected ? (
              <div className="fs-card p-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
                Select a proposal to inspect its deterministic tally, upgrade/freeze code hash,
                vesting schedule, challenger bonds, and Honeypot governance actions.
              </div>
            ) : (
              <>
                <div className="fs-card overflow-hidden">
                  <div className="fs-card-header">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[12px] font-semibold text-[#71717A]">
                        Proposal #{selected.id}
                      </span>
                      <PoolBadge poolId={selected.poolId} govKindHint={selected.govKindHint} />
                      <StatusPill
                        status={selected.status}
                        poolId={selected.poolId}
                        isExpired={selected.isExpired}
                      />
                      {isBootstrapApproved(selected) && (
                        <span className="fs-pill-purple">Bootstrap Approved</span>
                      )}
                    </div>
                    <span className="fs-badge-value text-[12.5px] font-semibold tabular-nums">
                      {selected.poolId === 0
                        ? selected.govKindHint === "bounty_top_up"
                          ? `${formatFort(selected.requestedAmount, 2)} FORT`
                          : selected.govKindHint === "freeze"
                            ? "Tier 4 Freeze (k=6)"
                            : selected.govKindHint === "upgrade"
                              ? "Tier 4 Upgrade (k=5)"
                              : selected.govKindHint === "milestone_dispute"
                                ? "Terminal Dispute (k=3)"
                                : "DAO Governance"
                        : `${formatFort(selected.requestedAmount, 2)} FORT`}
                    </span>
                  </div>

                  <div className="space-y-4 p-4">
                    <div>
                      <h2 className="text-[16px] font-semibold text-[#111113] dark:text-white">
                        {selected.title}
                      </h2>
                      <div className="mt-1.5 flex flex-wrap items-center gap-4 text-[12px] text-[#71717A] dark:text-[#8B949E]">
                        <span data-pii="true" className="ph-no-capture">
                          {selected.poolId === 0 ? "Target" : "Applicant"}:{" "}
                          <strong className="font-mono text-[#111113] dark:text-[#EAECEF]">
                            {selected.poolId === 0 && selected.govTargetAddress
                              ? shortHex(selected.govTargetAddress, 12, 8)
                              : selected.applicantHandle || shortHex(selected.applicant, 10, 6)}
                          </strong>
                        </span>
                        {selected.disputeParentGrantId && (
                          <button
                            type="button"
                            onClick={() =>
                              setSearchParams({ id: String(selected.disputeParentGrantId) })
                            }
                            className="fs-link font-semibold"
                          >
                            Parent Grant #{selected.disputeParentGrantId} →
                          </button>
                        )}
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
                        {selected.poolId !== 0 && (
                          <span className="font-mono text-[11px]">
                            SHA3: {shortHex(selected.specHash, 10, 6)}
                          </span>
                        )}
                      </div>

                      {/* Open Off-Chain Community Sentiment Bar */}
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
                          >
                            {formatSignedScore(sentiment.score)}
                          </span>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={reactBusy}
                            onClick={() => void handleProposalReact(1)}
                            className={`inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12px] font-semibold transition-all active:scale-95 ${
                              sentiment.my_reaction === 1
                                ? "border-[#15803D] bg-[#15803D] text-white dark:border-[#22C55E] dark:bg-[#16A34A]"
                                : "border-[#D4D4CE] bg-white text-[#27272A] hover:border-[#15803D] hover:text-[#15803D] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#E4E4E7]"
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
                            className={`inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12px] font-semibold transition-all active:scale-95 ${
                              sentiment.my_reaction === -1
                                ? "border-[#DC2626] bg-[#DC2626] text-white dark:border-[#EF4444] dark:bg-[#DC2626]"
                                : "border-[#D4D4CE] bg-white text-[#27272A] hover:border-[#DC2626] hover:text-[#DC2626] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#E4E4E7]"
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
                            className="inline-flex h-8 items-center gap-1 rounded-full border border-[#D4D4CE] bg-white px-2.5 text-[11.5px] font-medium text-[#71717A] transition-colors hover:border-[#D97706] hover:text-[#B45309] dark:border-[#2E323D] dark:bg-[#171A21] dark:text-[#9CA3AF]"
                          >
                            <Flag className="h-3 w-3" />
                            <span>Report</span>
                          </button>
                        </div>
                      </div>
                      {waitingSignIn && reactBusy && (
                        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#C7D2FE] bg-[#EEF2FF] px-3 py-2 text-[12px] text-[#3730A3] dark:border-[#312E81] dark:bg-[#1E1B4B]/60 dark:text-[#C7D2FE]">
                          <span>
                            Switch to your connected <strong>Honeypot Wallet</strong> tab to approve
                            the free sign-in message (0 gas).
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

                    {/* FIP-120: Voluntary One-Way Bug Bounty Top-Up (k == 8) Inspector Card */}
                    {selected.poolId === 0 && selected.govKindHint === "bounty_top_up" && (
                      <div className="space-y-2.5 rounded-lg border border-[#F5D08A] bg-[#FFFBEB] p-3.5 text-[12px] dark:border-[#4D3B18] dark:bg-[#231B0B]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 font-semibold text-[#92400E] dark:text-[#FBBF24]">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            Voluntary One-Way Bug Bounty Top-Up (proposeBountyTopUp, k == 8)
                          </span>
                          <span className="font-mono text-[11.5px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
                            {formatFort(selected.requestedAmount, 2)} FORT
                          </span>
                        </div>
                        <p className="leading-relaxed text-[#78350F] dark:text-[#FDE68A]/90">
                          Upon ratification and timelock execution, transfers{" "}
                          <strong className="font-mono">
                            {formatFort(selected.requestedAmount, 2)} FORT
                          </strong>{" "}
                          one-way from the designated DAO pool into{" "}
                          <code className="font-mono">FortitudeBugBountyProxy</code> via{" "}
                          <code className="font-mono">topUpFromDao(bucket)</code>.
                        </p>
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#F5D08A]/70 pt-2 text-[11.5px] dark:border-[#4D3B18]">
                          <div className="inline-flex items-center gap-1 font-mono">
                            <span className="font-sans text-[#78350F] dark:text-[#FDE68A]/80">
                              Recipient:
                            </span>
                            <a
                              href={`${net.explorerUrl}/contract/${selected.govTargetAddress || snapshot.bugBountyProxy || BUG_BOUNTY_PROXY_ADDRESS[snapshot.chainId]}`}
                              target="_blank"
                              rel="noreferrer"
                              className="fs-link"
                            >
                              {shortHex(
                                selected.govTargetAddress ||
                                  snapshot.bugBountyProxy ||
                                  BUG_BOUNTY_PROXY_ADDRESS[snapshot.chainId],
                                12,
                                8
                              )}
                            </a>
                            <CopyButton
                              value={
                                selected.govTargetAddress ||
                                snapshot.bugBountyProxy ||
                                BUG_BOUNTY_PROXY_ADDRESS[snapshot.chainId]
                              }
                              label="Copy FortitudeBugBountyProxy address"
                            />
                          </div>
                          <a
                            href={BUG_BOUNTY_PORTAL_URL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-semibold text-[#92400E] underline dark:text-[#FBBF24]"
                          >
                            Bug Bounty Portal <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </div>
                    )}

                    {/* P0-3: DAO Upgrade (k == 5) & Freeze (k == 6) Code-Hash & Fixed Timelock Card */}
                    {selected.poolId === 0 &&
                      (selected.govKindHint === "upgrade" ||
                        selected.govKindHint === "freeze" ||
                        selected.pendingUpgradeCodeHash) && (
                        <div className="space-y-2.5 rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] p-3.5 text-[12px] dark:border-[#31255A] dark:bg-[#19152B]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="flex items-center gap-1.5 font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                              {selected.govKindHint === "freeze" ? (
                                <Lock className="h-3.5 w-3.5" />
                              ) : (
                                <Cpu className="h-3.5 w-3.5" />
                              )}
                              {selected.govKindHint === "freeze"
                                ? "Tier 4 Permanent Implementation Freeze (k == 6, P0-3)"
                                : "Tier 4 FIP-1967 DAO Proxy Upgrade (k == 5, P0-3)"}
                            </span>
                            <span className="font-mono text-[11px] font-semibold text-[#6D28D9] dark:text-[#A78BFA]">
                              Fixed Timelock:{" "}
                              {snapshot.chainId === 4134 ? "30 Days (Mainnet)" : "1 Hour (Maranaia)"}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 gap-2.5 font-mono text-[11.5px] sm:grid-cols-2">
                            <div>
                              <span className="fs-label block font-sans">
                                Target Implementation
                              </span>
                              <div className="inline-flex items-center gap-1">
                                <a
                                  href={`${net.explorerUrl}/contract/${selected.govTargetAddress}`}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="fs-link"
                                >
                                  {shortHex(selected.govTargetAddress, 14, 8)}
                                </a>
                                {selected.govTargetAddress && (
                                  <CopyButton
                                    value={selected.govTargetAddress}
                                    label="Copy target implementation address"
                                  />
                                )}
                              </div>
                            </div>
                            <div>
                              <span className="fs-label block font-sans">
                                Pinned Code Hash (FORTCODE)
                              </span>
                              {selected.pendingUpgradeCodeHash ? (
                                <div className="inline-flex items-center gap-1 text-[#111113] dark:text-white">
                                  <span>{shortHex(selected.pendingUpgradeCodeHash, 14, 8)}</span>
                                  <CopyButton
                                    value={selected.pendingUpgradeCodeHash}
                                    label="Copy pendingUpgradeCodeHash"
                                  />
                                </div>
                              ) : (
                                <span className="text-[#71717A]">
                                  Pinned on queueProposal()
                                </span>
                              )}
                            </div>
                          </div>

                          <div className="grid grid-cols-1 gap-2 border-t border-[#DDD6FE] pt-2 text-[11.5px] sm:grid-cols-2 dark:border-[#31255A]">
                            <div>
                              <span className="fs-label block">Timelock Countdown</span>
                              <span className="font-mono font-semibold text-[#111113] dark:text-white">
                                {selected.status === 2 && selected.timelockEta > 0
                                  ? nowMs >= selected.timelockEta
                                    ? "Timelock Elapsed"
                                    : `${formatCountdown(selected.timelockEta, nowMs)} (${new Date(selected.timelockEta).toLocaleString()})`
                                  : selected.status === 1
                                    ? `Starts after voting (${snapshot.chainId === 4134 ? "30d" : "1h"} fixed)`
                                    : "Finalized"}
                              </span>
                            </div>
                            <div>
                              <span className="fs-label block">Threshold Requirements</span>
                              <span className="font-mono text-[#5B21B6] dark:text-[#C4B5FD]">
                                ≥ 50% Quorum · &gt; 75% YES · &gt; 1/3 Non-Grexie Public Veto
                              </span>
                            </div>
                          </div>
                        </div>
                      )}

                    {/* G3: Expiry & Delayed-Execution Renewed 3-Day Veto Window Alerts */}
                    {selected.isExpired && (selected.status === 1 || selected.status === 2) && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-3.5 py-2.5 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                          <span>
                            <strong>Proposal Expired (G3):</strong> Passed the{" "}
                            {selected.status === 1
                              ? "7-day post-voting queue deadline"
                              : "14-day execution deadline"}
                            . Any user can permissionlessly call{" "}
                            <code className="font-mono">expireProposal({selected.id})</code> to
                            finalize cleanup and release slots.
                          </span>
                        </div>
                        <button
                          type="button"
                          disabled={!walletSession || Boolean(busyAction)}
                          onClick={() =>
                            void runAction(
                              "Expire Proposal",
                              encodeExpireProposalCalldata(selected.id)
                            )
                          }
                          className="fs-btn-danger py-1 text-[11.5px]"
                        >
                          Expire Proposal
                        </button>
                      </div>
                    )}

                    {selected.status === 2 &&
                      !selected.isExpired &&
                      selected.grantStatus &&
                      selected.grantStatus.renewedVetoEndsAt > 0 && (
                        <div className="rounded-lg border border-[#F5D08A] bg-[#FFFBEB] px-3.5 py-2.5 text-[12px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                          <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                            <span className="flex items-center gap-1.5">
                              <Clock className="h-4 w-4 shrink-0" />
                              Delayed-Execution Renewed 3-Day Veto Window Active (G3)
                            </span>
                            <span className="font-mono">
                              {nowMs >= selected.grantStatus.renewedVetoEndsAt
                                ? "Window Elapsed — Ready"
                                : formatCountdown(selected.grantStatus.renewedVetoEndsAt, nowMs)}
                            </span>
                          </div>
                          <p className="mt-1 leading-relaxed">
                            Execution was delayed more than 24 hours past timelock ETA. Finalization
                            is locked until{" "}
                            <code className="font-mono">
                              {new Date(selected.grantStatus.renewedVetoEndsAt).toLocaleString()}
                            </code>{" "}
                            so non-Grexie voters have an unavoidable 3-day veto window.
                          </p>
                        </div>
                      )}

                    {selected.status === 2 &&
                      !selected.isExpired &&
                      selected.timelockEta > 0 &&
                      nowMs > selected.timelockEta + DAY_MS &&
                      (!selected.grantStatus || selected.grantStatus.renewedVetoEndsAt === 0) && (
                        <div className="rounded-lg border border-[#F5D08A] bg-[#FFFBEB] px-3.5 py-2 text-[12px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                          <strong>Delayed Execution Notice (G3):</strong> More than 24h has elapsed
                          since <code className="font-mono">timelockEta</code>. The next call to{" "}
                          <code className="font-mono">finalizeAndAward</code> will open a mandatory
                          3-day renewed veto window (unless &lt;3 days remain before the 14-day
                          execution deadline, in which case it expires).
                        </div>
                      )}

                    {/* G1: Pending Revocation Claim Freeze Banner */}
                    {selected.grantStatus?.revokeFrozen && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-3.5 py-2.5 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                        <span className="flex items-center gap-2">
                          <ShieldAlert className="h-4 w-4 shrink-0" />
                          <span>
                            <strong>Claims Frozen (G1):</strong> A Grexie bootstrap revocation
                            action (#{selected.grantStatus.pendingRevokeBootId}) is pending its
                            7-day timelock. Vested claims are paused until resolved or vetoed.
                          </span>
                        </span>
                        <button
                          type="button"
                          onClick={() => setSearchParams({ tab: "bootstrap" })}
                          className="font-semibold underline"
                        >
                          Inspect Action #{selected.grantStatus.pendingRevokeBootId} →
                        </button>
                      </div>
                    )}

                    {/* G4 / P2-4: Closed Grant Preserved Claimable Banner */}
                    {selected.grantStatus?.grantClosed && (
                      <div className="rounded-lg border border-[#CFE2F3] bg-[#F0F7FC] px-3.5 py-2.5 text-[12px] text-[#065A87] dark:border-[#1F3A52] dark:bg-[#102030] dark:text-[#DDD6FE]">
                        <strong>Grant Closed — Earned Claimable Preserved:</strong> Unearned escrow
                        has been returned to Pool {selected.poolId}. Remaining preserved claimable
                        balance:{" "}
                        <strong className="font-mono">
                          {formatFort(selected.grantStatus.frozenClaimable, 2)} FORT
                        </strong>
                        .
                      </div>
                    )}

                    {/* Pool 4 Sponsorship Metadata */}
                    {selected.poolId === 4 && selected.sponsoredContract && (
                      <div className="rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] p-3 text-[12px] dark:border-[#1E3A2F] dark:bg-[#10241C]">
                        <div className="font-semibold text-[#0F5132] dark:text-[#56D39A]">
                          {isBootstrapApproved(selected) ? "Bootstrap-Approved" : "DAO-Approved"}{" "}
                          Smart Contract Sponsorship Grant (Pool 4, Non-Extractable)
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
                            {selected.maxFeePerTx
                              ? `${formatFort(selected.maxFeePerTx, 8)} FORT`
                              : "—"}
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
                          Math.round(selected.vestingDurationMs / DAY_MS) || 90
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
                            ? selected.vestingStartAt + validityDays * DAY_MS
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
                              Pool 4 sponsorship grants activate immediately with permanent global{" "}
                              <code className="font-mono">sponsor_id</code> binding (P2-5). Unspent
                              allowance settles back to Pool 4 on expiry.
                            </p>
                            <div className="grid grid-cols-3 gap-3 border-t border-[#E5E5E0] pt-3 text-[12px] dark:border-[#20242C]">
                              <div>
                                <div className="fs-label">Sponsored Fees Used</div>
                                <div className="font-mono font-semibold tabular-nums">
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
                                <div className="font-mono font-semibold text-[#198754] tabular-nums dark:text-[#56D39A]">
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
                    ) : selected.poolId !== 0 ? (
                      <div className="space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 dark:border-[#20242C] dark:bg-[#0E1015]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                            Per-Grant Vesting Terms &amp; Milestone Schedule
                          </h3>
                          <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                            {(selected.upfrontBps / 100).toFixed(0)}% Upfront ·{" "}
                            {Math.round(selected.cliffDurationMs / DAY_MS)}d Cliff ·{" "}
                            {Math.round(selected.vestingDurationMs / DAY_MS)}d Linear ·{" "}
                            {selected.approvedMilestones}/{selected.milestoneCount} Milestones
                          </span>
                        </div>

                        <VestingChart
                          totalAmountWei={selected.requestedAmount}
                          upfrontBps={selected.upfrontBps}
                          cliffDays={Math.round(selected.cliffDurationMs / DAY_MS)}
                          vestingDays={Math.round(selected.vestingDurationMs / DAY_MS)}
                          milestoneCount={selected.milestoneCount}
                          approvedMilestones={selected.approvedMilestones}
                          startTimeMs={selected.vestingStartAt || undefined}
                          nowMs={nowMs}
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

                        {/* FIP-120: Optional Per-Proposal Smart-Contract Payout Split Display */}
                        {selected.contractSplit && selected.contractSplit.shareBps > 0 && (() => {
                          const spl = selected.contractSplit!;
                          const contractPct = spl.shareBps / 100;
                          const walletPct = (10_000 - spl.shareBps) / 100;
                          const claimSplit = computeSplitPayout(selected.claimableNow, spl.shareBps);
                          const totalSplit = computeSplitPayout(
                            selected.requestedAmount,
                            spl.shareBps
                          );
                          return (
                            <div className="space-y-2 rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] p-3 text-[12px] dark:border-[#31255A] dark:bg-[#19152B]">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="flex items-center gap-1.5 font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                                  <Split className="h-3.5 w-3.5" />
                                  Smart-Contract Payout Split (getProposalContractSplit)
                                </span>
                                <span className="font-mono text-[11.5px] font-semibold text-[#5B21B6] dark:text-[#C4B5FD]">
                                  {walletPct.toFixed(spl.shareBps % 100 === 0 ? 0 : 2)}% Wallet ·{" "}
                                  {contractPct.toFixed(spl.shareBps % 100 === 0 ? 0 : 2)}% Contract
                                </span>
                              </div>
                              <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#22252E]">
                                <div
                                  style={{ width: `${walletPct}%` }}
                                  className="bg-[#157347]"
                                />
                                <div
                                  style={{ width: `${contractPct}%` }}
                                  className="bg-[#4E2A9E]"
                                />
                              </div>
                              <div className="grid grid-cols-1 gap-2 font-mono text-[11.5px] sm:grid-cols-2">
                                <div>
                                  <span className="fs-label block font-sans">
                                    Target Smart Contract
                                  </span>
                                  <div className="inline-flex items-center gap-1">
                                    <a
                                      href={`${net.explorerUrl}/contract/${spl.targetContract}`}
                                      target="_blank"
                                      rel="noreferrer"
                                      className="fs-link"
                                    >
                                      {shortHex(spl.targetContract, 12, 8)}
                                    </a>
                                    <CopyButton
                                      value={spl.targetContract}
                                      label="Copy split target contract address"
                                    />
                                  </div>
                                </div>
                                <div>
                                  <span className="fs-label block font-sans">
                                    Total Grant Split
                                  </span>
                                  <span className="text-[#111113] dark:text-white">
                                    {formatFort(totalSplit.walletPart, 2)} Wallet /{" "}
                                    {formatFort(totalSplit.contractPart, 2)} Contract
                                  </span>
                                </div>
                              </div>
                              {selected.claimableNow > 0n && (
                                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#DDD6FE] pt-2 font-mono text-[11px] dark:border-[#31255A]">
                                  <span className="text-[#157347] dark:text-[#6EE7B7]">
                                    Next Claim → Honeypot: {formatFort(claimSplit.walletPart, 2)}{" "}
                                    FORT
                                  </span>
                                  <span className="text-[#4E2A9E] dark:text-[#C4B5FD]">
                                    Next Claim → Contract: {formatFort(claimSplit.contractPart, 2)}{" "}
                                    FORT
                                  </span>
                                </div>
                              )}
                              {spl.calldataHex && spl.calldataHex !== "0x" && (
                                <div className="flex items-center justify-between gap-2 border-t border-[#DDD6FE] pt-1.5 font-mono text-[11px] text-[#5B21B6] dark:border-[#31255A] dark:text-[#C4B5FD]/80">
                                  <span className="truncate">
                                    Contract Calldata: {shortHex(spl.calldataHex, 24, 12)}
                                  </span>
                                  <CopyButton
                                    value={spl.calldataHex}
                                    label="Copy split contract calldata"
                                  />
                                </div>
                              )}
                            </div>
                          );
                        })()}

                        {/* G4 & P2-4: Milestone Disputes, Challenger Bonds & 180-Day Clawback Panel */}
                        {selected.status >= 3 && (
                          <div className="space-y-2.5 border-t border-[#E5E5E0] pt-3 text-[12px] dark:border-[#20242C]">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-[#111113] dark:text-white">
                                Milestone Disputes, Challenger Bonds (G4) &amp; 180d Clawback (P2-4)
                              </span>
                              <span className="font-mono text-[11px] text-[#71717A]">
                                Global Bond Escrow:{" "}
                                {formatFort(
                                  snapshot.bondEscrow ??
                                    snapshot.custodyAccounting?.bondEscrow ??
                                    0n,
                                  2
                                )}{" "}
                                FORT
                              </span>
                            </div>

                            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                              <div className="rounded-md border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#15171C]">
                                <div className="fs-label">Required Challenge Bond</div>
                                <div className="mt-0.5 font-mono text-[13px] font-semibold tabular-nums text-[#D97706] dark:text-[#FBBF24]">
                                  {selected.requiredChallengeBond !== undefined
                                    ? `${formatFort(selected.requiredChallengeBond, 2)} FORT`
                                    : "2% (10–200 FORT)"}
                                </div>
                                <div className="text-[10.5px] text-[#71717A]">
                                  2% of tranche, clamped 10–200 FORT
                                </div>
                              </div>
                              <div className="rounded-md border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#15171C]">
                                <div className="fs-label">Challenge Cycle Cap</div>
                                <div className="mt-0.5 font-mono text-[13px] font-semibold text-[#111113] dark:text-white">
                                  {selected.grantStatus?.activeDisputeId ? (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setSearchParams({
                                          id: String(selected.grantStatus!.activeDisputeId),
                                        })
                                      }
                                      className="fs-link font-mono"
                                    >
                                      Cycle 2 Dispute #{selected.grantStatus.activeDisputeId} →
                                    </button>
                                  ) : selected.grantStatus?.grantClosed ? (
                                    "Closed (Terminal)"
                                  ) : (
                                    "Max 2 Cycles"
                                  )}
                                </div>
                                <div className="text-[10.5px] text-[#71717A]">
                                  Cycle 0 reopens · Cycle 1 opens k=3 dispute
                                </div>
                              </div>
                              <div className="rounded-md border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#15171C]">
                                <div className="fs-label">180d Clawback Deadline</div>
                                <div className="mt-0.5 font-mono text-[13px] font-semibold tabular-nums text-[#111113] dark:text-white">
                                  {selected.grantStatus &&
                                  selected.grantStatus.clawbackDeadline > 0
                                    ? nowMs >= selected.grantStatus.clawbackDeadline
                                      ? "Reclaimable Now"
                                      : formatCountdown(
                                          selected.grantStatus.clawbackDeadline,
                                          nowMs
                                        )
                                    : "—"}
                                </div>
                                <div className="font-mono text-[10.5px] text-[#71717A]">
                                  {selected.grantStatus &&
                                  selected.grantStatus.clawbackDeadline > 0
                                    ? new Date(
                                        selected.grantStatus.clawbackDeadline
                                      ).toLocaleDateString()
                                    : "180d post-vesting"}
                                </div>
                              </div>
                            </div>

                            {/* Per-Milestone Bond State Inspector (`getMilestoneBondState`) */}
                            <div className="rounded-md border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#15171C]">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                  <span className="fs-label">Milestone Bond State</span>
                                  <select
                                    value={msBondIdx}
                                    onChange={(e) => setMsBondIdx(Number(e.target.value))}
                                    className="fs-select h-[26px] w-auto py-0 text-[11px]"
                                  >
                                    {Array.from(
                                      { length: Math.max(1, selected.milestoneCount) },
                                      (_, idx) => (
                                        <option key={idx} value={idx}>
                                          Milestone #{idx + 1} (idx {idx})
                                        </option>
                                      )
                                    )}
                                  </select>
                                </div>
                                {msBondLoading ? (
                                  <span className="font-mono text-[11px] text-[#71717A]">
                                    Syncing…
                                  </span>
                                ) : msBondState ? (
                                  <span
                                    className={
                                      msBondState.status === 1
                                        ? "fs-pill-shielded"
                                        : msBondState.status === 2
                                          ? "fs-pill-red"
                                          : "fs-pill-muted"
                                    }
                                  >
                                    {msBondState.status === 1
                                      ? "Refundable"
                                      : msBondState.status === 2
                                        ? "Slashed to Pool"
                                        : msBondState.totalBond > 0n
                                          ? "Escrowed"
                                          : "No Bonds"}
                                  </span>
                                ) : null}
                              </div>
                              {msBondState && (
                                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11.5px] text-[#52525B] dark:text-[#A1A1AA]">
                                  <span>
                                    Total MS Bond: {formatFort(msBondState.totalBond, 2)} FORT
                                  </span>
                                  <span>
                                    Your Bond: {formatFort(msBondState.challengerBond, 2)} FORT
                                    {msBondState.claimed ? " (Claimed)" : ""}
                                  </span>
                                  {msBondState.status === 1 &&
                                    msBondState.challengerBond > 0n &&
                                    !msBondState.claimed && (
                                      <button
                                        type="button"
                                        disabled={!walletSession || Boolean(busyAction)}
                                        onClick={() => {
                                          const claim = encodeClaimChallengeBondRefundCalldata(
                                            selected.id,
                                            msBondIdx,
                                            msBondState.challengerBond
                                          );
                                          void runAction(
                                            `Claim Bond Refund (MS #${msBondIdx + 1})`,
                                            claim.dataHex,
                                            claim.payoutSlots
                                          );
                                        }}
                                        className="fs-btn-emerald py-1 font-sans text-[11px]"
                                      >
                                        <Wallet className="h-3 w-3" />
                                        Claim {formatFort(msBondState.challengerBond, 2)} FORT
                                        Refund
                                      </button>
                                    )}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : null}

                    {/* Governance Approval / Deterministic Tally Engine (G2) */}
                    {isBootstrapApproved(selected) ? (
                      <div className="space-y-2 rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] px-3.5 py-3 text-[12px] dark:border-[#31255A] dark:bg-[#19152B]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                            <Award className="h-3.5 w-3.5 shrink-0" />
                            Approved via Bounded Bootstrap Action (G1)
                          </span>
                          <span className="font-mono text-[11px] text-[#6D28D9] dark:text-[#A78BFA]">
                            executeBootstrapAction()
                            {selected.vestingStartAt > 0
                              ? ` · ${new Date(selected.vestingStartAt).toLocaleDateString()}`
                              : ""}
                          </span>
                        </div>
                        <p className="leading-relaxed text-[#5B21B6]/90 dark:text-[#C4B5FD]/80">
                          Ratified via a 7-day timelocked, commit-pinned Grexie bootstrap action
                          without exceeding the &gt;1/3 non-Grexie public veto threshold.
                        </p>
                      </div>
                    ) : (
                      <div className="space-y-2.5 rounded-lg border border-[#E5E5E0] bg-white p-3.5 dark:border-[#20242C] dark:bg-[#12141A]">
                        {(() => {
                          const tally = selected.tally;
                          const effSnapPower =
                            tally && tally.allEffPower > 0n
                              ? tally.allEffPower
                              : snapshot.totalActiveVotingPower;
                          const nonGrexiePower =
                            tally && tally.nonGrexieEffPower > 0n
                              ? tally.nonGrexieEffPower
                              : effSnapPower;
                          const yW = tally?.tallyDone ? tally.yesWeight : selected.yesWeight;
                          const nW = tally?.tallyDone ? tally.noWeight : selected.noWeight;
                          const aW = tally?.tallyDone
                            ? tally.abstainWeight
                            : selected.abstainWeight;
                          const totalCast = yW + nW + aW;
                          const dec = yW + nW;
                          const yesPct = dec > 0n ? Number((yW * 100n) / dec) : 0;
                          const quorumPct =
                            effSnapPower > 0n
                              ? Math.min(100, Number((totalCast * 100n) / effSnapPower))
                              : 0;
                          const vetoPct =
                            nonGrexiePower > 0n
                              ? Math.min(
                                  100,
                                  Number((selected.vetoWeight * 10000n) / nonGrexiePower) / 100
                                )
                              : 0;
                          const vetoBarWidth = Math.min(100, (vetoPct / 33.34) * 100);
                          const voteCount = tally?.voteCount ?? selected.voterCount;

                          return (
                            <>
                              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                                <span className="font-semibold text-[#111113] dark:text-white">
                                  Deterministic Tally Engine ({voteCount} ballots)
                                </span>
                                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                                  {tally && (
                                    <span
                                      className={
                                        tally.tallyDone
                                          ? "fs-pill-shielded"
                                          : tally.snapDone
                                            ? "fs-pill-amber"
                                            : "fs-pill-muted"
                                      }
                                    >
                                      {tally.tallyDone
                                        ? "Tally Finalized"
                                        : tally.snapDone
                                          ? "Snapshot Done · Tally Pending"
                                          : "Ballots Collecting"}
                                    </span>
                                  )}
                                  <span className="text-[#71717A] tabular-nums dark:text-[#8B949E]">
                                    Quorum: {quorumPct}% / {(snapshot.quorumBps / 100).toFixed(0)}%,
                                    Approval: {yesPct}% / &gt;
                                    {(snapshot.approvalBps / 100).toFixed(0)}%
                                  </span>
                                </div>
                              </div>

                              {selected.status === 1 && tally && !tally.tallyDone && (
                                <div className="text-[11.5px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                                  Ballots are deterministically weighed at voting end (
                                  <code className="font-mono">
                                    {selected.votingEndsAt > 0
                                      ? new Date(selected.votingEndsAt).toLocaleString()
                                      : "—"}
                                  </code>
                                  ) with an O(20) water-filling concentration cap (G2).
                                  {selected.votingEndsAt > 0 && nowMs < selected.votingEndsAt
                                    ? ` Voting closes in ${formatCountdown(selected.votingEndsAt, nowMs)}.`
                                    : selected.votingEndsAt > 0
                                      ? ` Queue deadline in ${formatCountdown(selected.votingEndsAt + WEEK_MS, nowMs)}.`
                                      : ""}
                                </div>
                              )}

                              <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#1E222A]">
                                <div style={{ width: `${yesPct}%` }} className="bg-[#198754]" />
                                <div
                                  style={{ width: `${dec > 0n ? 100 - yesPct : 0}%` }}
                                  className="bg-[#DC3545]"
                                />
                              </div>

                              <div className="flex flex-wrap justify-between gap-2 font-mono text-[11.5px] tabular-nums">
                                <span className="text-[#198754] dark:text-[#56D39A]">
                                  YES: {yW.toLocaleString()}
                                </span>
                                <span className="text-[#DC3545] dark:text-[#F87171]">
                                  NO: {nW.toLocaleString()}
                                </span>
                                <span className="text-[#71717A] dark:text-[#8B949E]">
                                  ABSTAIN: {aW.toLocaleString()}
                                </span>
                                {tally && tally.allCap > 0n && tally.allCap < 18446744073709551615n && (
                                  <span className="text-[#4E2A9E] dark:text-[#C4B5FD]">
                                    Cap: {tally.allCap.toLocaleString()}
                                  </span>
                                )}
                              </div>

                              {/* > 1/3 Non-Grexie Public Veto Bar during Timelock Queued (status == 2) */}
                              {selected.status === 2 && (
                                <div className="space-y-1.5 border-t border-[#E5E5E0] pt-2.5 dark:border-[#20242C]">
                                  <div className="flex flex-wrap items-center justify-between text-[11.5px]">
                                    <span className="font-semibold text-[#D97706] dark:text-[#FBBF24]">
                                      Non-Grexie Public Veto Progress (&gt; 1/3 Cancels)
                                    </span>
                                    <span className="font-mono font-semibold tabular-nums text-[#D97706] dark:text-[#FBBF24]">
                                      {vetoPct.toFixed(2)}% / 33.34% ({selected.vetoWeight.toLocaleString()}{" "}
                                      / {nonGrexiePower.toLocaleString()})
                                    </span>
                                  </div>
                                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#1E222A]">
                                    <div
                                      style={{ width: `${vetoBarWidth}%` }}
                                      className="h-full rounded-full bg-[#D97706]"
                                    />
                                  </div>
                                  <div className="flex flex-wrap justify-between font-mono text-[10.5px] text-[#71717A]">
                                    <span>
                                      Timelock ETA:{" "}
                                      {selected.timelockEta > 0
                                        ? `${formatCountdown(selected.timelockEta, nowMs)} (${new Date(selected.timelockEta).toLocaleString()})`
                                        : "—"}
                                    </span>
                                    <span>
                                      14d Exec Deadline:{" "}
                                      {selected.timelockEta > 0
                                        ? formatCountdown(
                                            selected.timelockEta + EXEC_DEADLINE_MS,
                                            nowMs
                                          )
                                        : "—"}
                                    </span>
                                  </div>
                                </div>
                              )}
                            </>
                          );
                        })()}
                      </div>
                    )}

                    {/* Honeypot Interactive Governance, Tally, Milestone & Payout Actions */}
                    <div className="space-y-3 border-t border-[#E5E5E0] pt-3.5 dark:border-[#20242C]">
                      {!walletSession && (
                        <div className="flex items-start gap-2.5 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] px-3 py-2.5 text-[12px] leading-relaxed text-[#4B5563] dark:border-[#23272F] dark:bg-[#171A21] dark:text-[#9CA3AF]">
                          <Wallet className="mt-0.5 h-4 w-4 shrink-0 text-[#4E2A9E]" />
                          <span>
                            Connect your <strong>Honeypot Wallet</strong> in the header to cast
                            reputation votes, challenge or finalize milestones, or claim shielded
                            FORT payouts.
                          </span>
                        </div>
                      )}

                      {walletSession && selected.status === 1 && !canVote && (
                        <div className="flex items-start gap-2.5 rounded-lg border border-[#F5D08A] bg-[#FFFBEB] px-3 py-2.5 text-[12px] leading-relaxed text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                          <span>
                            Your connected Honeypot wallet currently has{" "}
                            <strong>0 voting reputation</strong>. Register on the Reputation tab to
                            participate in on-chain governance.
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
                        {/* STATUS 1: VOTING OPEN */}
                        {selected.status === 1 && !selected.isExpired && (
                          <>
                            {nowMs < selected.votingEndsAt && (
                              <>
                                <button
                                  type="button"
                                  disabled={!walletSession || !canVote || Boolean(busyAction)}
                                  onClick={() =>
                                    void runAction(
                                      "Vote YES",
                                      encodeCastVoteCalldata(selected.id, 1)
                                    )
                                  }
                                  className={`fs-btn-emerald ${
                                    recommendedVote === "yes"
                                      ? "ring-2 ring-[#4E2A9E] ring-offset-1"
                                      : ""
                                  }`}
                                >
                                  <ThumbsUp className="h-3.5 w-3.5" />
                                  Vote YES (Honeypot)
                                </button>
                                <button
                                  type="button"
                                  disabled={!walletSession || !canVote || Boolean(busyAction)}
                                  onClick={() =>
                                    void runAction(
                                      "Vote NO",
                                      encodeCastVoteCalldata(selected.id, 2)
                                    )
                                  }
                                  className={`fs-btn-danger ${
                                    recommendedVote === "no"
                                      ? "ring-2 ring-[#4E2A9E] ring-offset-1"
                                      : ""
                                  }`}
                                >
                                  <ThumbsDown className="h-3.5 w-3.5" />
                                  Vote NO
                                </button>
                                <button
                                  type="button"
                                  disabled={!walletSession || !canVote || Boolean(busyAction)}
                                  onClick={() =>
                                    void runAction(
                                      "Vote ABSTAIN",
                                      encodeCastVoteCalldata(selected.id, 3)
                                    )
                                  }
                                  className={`fs-btn-secondary ${
                                    recommendedVote === "abstain"
                                      ? "ring-2 ring-[#4E2A9E] ring-offset-1"
                                      : ""
                                  }`}
                                >
                                  Abstain
                                </button>
                              </>
                            )}
                            {selected.tally && selected.tally.allEffPower === 0n && (
                              <button
                                type="button"
                                disabled={!walletSession || Boolean(busyAction)}
                                onClick={() =>
                                  void runAction(
                                    "Advance Proposal Snapshot",
                                    encodeAdvanceProposalSnapshotCalldata(selected.id, 128)
                                  )
                                }
                                className="fs-btn-secondary"
                              >
                                <RefreshCcw className="h-3.5 w-3.5" />
                                Advance Snapshot
                              </button>
                            )}
                            {nowMs >= selected.votingEndsAt &&
                              selected.tally &&
                              !selected.tally.tallyDone && (
                                <button
                                  type="button"
                                  disabled={!walletSession || Boolean(busyAction)}
                                  onClick={() =>
                                    void runAction(
                                      "Advance Proposal Tally",
                                      encodeAdvanceProposalTallyCalldata(selected.id, 128)
                                    )
                                  }
                                  className="fs-btn-secondary"
                                >
                                  <RefreshCcw className="h-3.5 w-3.5" />
                                  Advance Tally (G2)
                                </button>
                              )}
                            <button
                              type="button"
                              disabled={!walletSession || Boolean(busyAction)}
                              onClick={() =>
                                void runAction(
                                  "Queue Proposal",
                                  encodeSimpleProposalActionCalldata(
                                    "queueProposal(u64)",
                                    selected.id
                                  )
                                )
                              }
                              className="fs-btn-secondary"
                            >
                              <Clock className="h-3.5 w-3.5" />
                              Close &amp; Queue
                            </button>
                          </>
                        )}

                        {/* STATUS 2: TIMELOCK QUEUED */}
                        {selected.status === 2 && !selected.isExpired && (
                          <>
                            <button
                              type="button"
                              disabled={!walletSession || Boolean(busyAction)}
                              onClick={() =>
                                void runAction(
                                  selected.poolId === 0
                                    ? "Execute Governance Action"
                                    : "Finalize & Award Grant",
                                  encodeSimpleProposalActionCalldata(
                                    "finalizeAndAward(u64)",
                                    selected.id
                                  )
                                )
                              }
                              className="fs-btn-primary"
                            >
                              <Award className="h-3.5 w-3.5" />
                              {selected.poolId === 0
                                ? "Execute After Timelock"
                                : "Finalize After Timelock"}
                            </button>
                            {!isAuthority && (
                              <button
                                type="button"
                                disabled={!walletSession || !canVote || Boolean(busyAction)}
                                onClick={() =>
                                  void runAction(
                                    "Cast >1/3 Public Veto",
                                    encodeSimpleProposalActionCalldata(
                                      "vetoProposal(u64)",
                                      selected.id
                                    )
                                  )
                                }
                                className="fs-btn-danger"
                              >
                                <ShieldAlert className="h-3.5 w-3.5" />
                                Public Veto (&gt;1/3)
                              </button>
                            )}
                          </>
                        )}

                        {/* G1: Authority Bootstrap Scheduling (Award with 4-Field Disclosure) & Immediate Veto */}
                        {isAuthority &&
                          isBootstrapActive &&
                          (selected.status === 1 || selected.status === 2) &&
                          !selected.isExpired && (
                            <>
                              {selected.poolId !== 0 && (
                                <button
                                  type="button"
                                  disabled={!walletSession || Boolean(busyAction)}
                                  onClick={() => {
                                    setAwardDisclosure({
                                      targetName: selected.title.slice(0, 128),
                                      reason: "",
                                      rationaleUrl: "",
                                      rationaleHash: "",
                                    });
                                    setAwardModalTarget(selected);
                                  }}
                                  className="fs-btn-secondary"
                                  title="Schedule a 7-day timelocked Grexie bootstrap award with mandatory 4-field disclosure"
                                >
                                  <Award className="h-3.5 w-3.5 text-[#4E2A9E]" />
                                  Schedule Bootstrap Award (7d)
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={!walletSession || Boolean(busyAction)}
                                onClick={() => {
                                  setAuthVetoReason("");
                                  setAuthVetoTarget(selected);
                                }}
                                className="fs-btn-danger"
                                title="Immediate Grexie bootstrap veto over voting/queued proposal (including upgrades & freezes)"
                              >
                                <Ban className="h-3.5 w-3.5" />
                                Authority Veto Proposal
                              </button>
                            </>
                          )}

                        {/* STATUS 3: AWARDED GRANT ACTIONS */}
                        {selected.status === 3 && selected.poolId !== 0 && (
                          <>
                            {selected.poolId !== 4 && (() => {
                              const splitBps = selected.contractSplit?.shareBps ?? 0;
                              const splitNow = computeSplitPayout(selected.claimableNow, splitBps);
                              const claimLabel =
                                splitBps === 10_000
                                  ? `Claim ${formatFort(selected.claimableNow, 2)} FORT to Contract (100%)`
                                  : splitBps > 0
                                    ? `Claim ${formatFort(selected.claimableNow, 2)} FORT (${formatFort(splitNow.walletPart, 2)} Wallet + ${formatFort(splitNow.contractPart, 2)} Contract)`
                                    : `Claim ${formatFort(selected.claimableNow, 2)} FORT to Honeypot`;
                              return (
                                <button
                                  type="button"
                                  disabled={
                                    !walletSession ||
                                    selected.claimableNow <= 0n ||
                                    Boolean(selected.grantStatus?.revokeFrozen) ||
                                    Boolean(busyAction)
                                  }
                                  onClick={() => {
                                    const claim = encodeClaimGrantVestedCalldata(
                                      selected.id,
                                      selected.claimableNow,
                                      splitBps
                                    );
                                    void runAction(
                                      splitBps === 10_000
                                        ? "Claim Vested Grant to Smart Contract"
                                        : splitBps > 0
                                          ? "Claim Vested Grant (Wallet + Contract Split)"
                                          : "Claim Vested Grant to Honeypot",
                                      claim.dataHex,
                                      claim.payoutSlots
                                    );
                                  }}
                                  className="ph-no-capture fs-btn-emerald"
                                  data-pii="true"
                                  title={
                                    isRecipient
                                      ? splitBps === 10_000
                                        ? "Deliver 100% of this vested tranche directly to the configured smart contract (no sealed wallet envelope)"
                                        : "Seal a confidential OS-CSPRNG ML-KEM-1024 shielded FORT output directly in Honeypot"
                                      : "Callable by the grant recipient wallet"
                                  }
                                >
                                  <Wallet className="h-3.5 w-3.5" />
                                  {claimLabel}
                                </button>
                              );
                            })()}

                            {selected.poolId !== 4 &&
                              !selected.grantStatus?.grantClosed &&
                              selected.approvedMilestones < selected.milestoneCount && (
                                <>
                                  <button
                                    type="button"
                                    disabled={
                                      !walletSession ||
                                      (!isAuthority && !isReviewer) ||
                                      Boolean(busyAction)
                                    }
                                    onClick={() =>
                                      void runAction(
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
                                    Approve MS {selected.approvedMilestones + 1}/
                                    {selected.milestoneCount}
                                  </button>

                                  <button
                                    type="button"
                                    disabled={!walletSession || Boolean(busyAction)}
                                    onClick={() =>
                                      void runAction(
                                        "Finalize Elapsed Milestone",
                                        encodeFinalizeMilestoneCalldata(selected.id)
                                      )
                                    }
                                    className="fs-btn-secondary"
                                    title="Permissionlessly settle an elapsed 7-day unchallenged milestone window & unlock sub-threshold bonds"
                                  >
                                    <ShieldCheck className="h-3.5 w-3.5 text-[#198754]" />
                                    Finalize Milestone
                                  </button>

                                  <button
                                    type="button"
                                    disabled={
                                      !walletSession ||
                                      !canVote ||
                                      selected.requiredChallengeBond === undefined ||
                                      Boolean(busyAction)
                                    }
                                    onClick={() =>
                                      void runAction(
                                        `Challenge Milestone (Bond ${formatFort(selected.requiredChallengeBond ?? 0n, 2)} FORT)`,
                                        encodeSimpleProposalActionCalldata(
                                          "challengeMilestone(u64)",
                                          selected.id
                                        ),
                                        undefined,
                                        selected.requiredChallengeBond ?? 0n
                                      )
                                    }
                                    className="fs-btn-danger"
                                    title="Attach exact requiredChallengeBond(id) FORT to challenge an approved milestone during its 7-day window (max 2 cycles)"
                                  >
                                    <ShieldAlert className="h-3.5 w-3.5" />
                                    Challenge MS (
                                    {selected.requiredChallengeBond !== undefined
                                      ? `${formatFort(selected.requiredChallengeBond, 2)} FORT`
                                      : "Bond"}
                                    )
                                  </button>

                                  <button
                                    type="button"
                                    disabled={!walletSession || Boolean(busyAction)}
                                    onClick={() =>
                                      void runAction(
                                        "Advance Milestone Snapshot",
                                        encodeAdvanceMilestoneSnapshotCalldata(selected.id, 128)
                                      )
                                    }
                                    className="fs-btn-secondary text-[11.5px]"
                                  >
                                    <RefreshCcw className="h-3 w-3" />
                                    Advance MS Snapshot
                                  </button>
                                </>
                              )}

                            {/* P2-4: Permissionless 180-Day Post-Vesting Clawback */}
                            {selected.poolId !== 4 &&
                              !selected.grantStatus?.grantClosed &&
                              selected.grantStatus &&
                              selected.grantStatus.clawbackDeadline > 0 &&
                              nowMs >= selected.grantStatus.clawbackDeadline && (
                                <button
                                  type="button"
                                  disabled={!walletSession || Boolean(busyAction)}
                                  onClick={() =>
                                    void runAction(
                                      "Reclaim Expired Grant Escrow",
                                      encodeReclaimExpiredGrantCalldata(selected.id)
                                    )
                                  }
                                  className="fs-btn-secondary"
                                  title="Permissionless 180-day post-vesting clawback returning strictly unearned escrow while preserving earned claimables"
                                >
                                  <RefreshCcw className="h-3.5 w-3.5" />
                                  Reclaim Expired Grant (180d)
                                </button>
                              )}

                            {/* DAO Vote Revoke (open to any eligible voter) */}
                            {canVote && !selected.grantStatus?.grantClosed && (
                              <button
                                type="button"
                                disabled={!walletSession || Boolean(busyAction)}
                                onClick={() =>
                                  void runAction(
                                    "Propose DAO Grant Revocation",
                                    encodeVoteRevokeGrantCalldata(selected.id, false)
                                  )
                                }
                                className="fs-btn-secondary"
                              >
                                Propose DAO Revoke
                              </button>
                            )}

                            {/* G1: Schedule Bootstrap Revoke (7d timelock + 4-field disclosure) */}
                            {isAuthority && isBootstrapActive && (
                              <button
                                type="button"
                                disabled={!walletSession || Boolean(busyAction)}
                                onClick={() => {
                                  setRevokeAsFraud(false);
                                  setRevokeDisclosure({
                                    targetName: selected.title.slice(0, 128),
                                    reason: "",
                                    rationaleUrl: "",
                                    rationaleHash: "",
                                  });
                                  setRevokeTarget(selected);
                                }}
                                data-pii="true"
                                className="ph-no-capture fs-btn-danger"
                              >
                                <Ban className="h-3.5 w-3.5" />
                                Schedule Revoke (7d)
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
                    isBootstrapActive &&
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
                    void fetchProposalDiscussion(
                      snapshot.chainId,
                      selected.id,
                      discussionToken
                    ).then((d) => {
                      setComments(d.comments);
                      setHiddenReportedCount(d.hidden_reported_count);
                      setSentiment(d.sentiment);
                    });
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
      )}

      {/* G1: Schedule Bootstrap Award Modal (4-Field Disclosure) */}
      {awardModalTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          onClick={() => !busyAction && setAwardModalTarget(null)}
        >
          <div
            data-pii="true"
            className="ph-no-capture max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14.5px] font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                <Award className="h-4 w-4" />
                <span>Schedule Bootstrap Award — Proposal #{awardModalTarget.id}</span>
              </div>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setAwardModalTarget(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 p-5">
              <p className="text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                Schedules <code className="font-mono">authorityAwardGrant</code> for{" "}
                <strong>{formatFort(awardModalTarget.requestedAmount, 2)} FORT</strong> under a
                mandatory <strong>7-day fixed timelock</strong> and{" "}
                <strong>&gt;1/3 non-Grexie public veto</strong> window.
              </p>
              <BootstrapDisclosureFields value={awardDisclosure} onChange={setAwardDisclosure} />
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setAwardModalTarget(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!walletSession || !awardDisclosureCheck.ok || Boolean(busyAction)}
                onClick={() => {
                  const target = awardModalTarget;
                  const disc = awardDisclosure;
                  setAwardModalTarget(null);
                  void runAction(
                    `Schedule Bootstrap Award #${target.id}`,
                    encodeAuthorityAwardGrantCalldata(target.id, disc)
                  );
                }}
                className="fs-btn-primary"
              >
                Schedule 7d Timelocked Award
              </button>
            </div>
          </div>
        </div>
      )}

      {/* G1: Schedule Bootstrap Revoke & Clawback Modal (4-Field Disclosure + Immediate Claim Freeze) */}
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
            className="ph-no-capture max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-[#DC3545] dark:text-[#F87171]" />
                <h2
                  id="revoke-grant-title"
                  className="text-[14.5px] font-semibold text-[#111113] dark:text-white"
                >
                  Schedule Grant Revocation (7d Timelock + Claim Freeze)
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                disabled={Boolean(busyAction)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
                aria-label="Close confirmation"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-5">
              <p className="text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                Schedules a <strong>7-day timelocked</strong> bootstrap revocation for Proposal{" "}
                <strong className="font-mono text-[#111113] dark:text-white">
                  #{revokeTarget.id}
                </strong>
                . Vested claims are frozen immediately while non-Grexie voters review the public
                disclosure and retain a &gt;1/3 veto right.
              </p>

              <label
                className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors ${
                  revokeAsFraud
                    ? "border-[#F5C2C7] bg-[#FEF2F2] dark:border-[#5C2029] dark:bg-[#2A1216]"
                    : "border-[#E5E5E0] bg-white hover:bg-[#FAFAF8] dark:border-[#262932] dark:bg-[#15171C]"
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
                    Permanently zeroes the recipient&apos;s grant delivery reputation and voting
                    standing upon execution.
                  </span>
                </span>
              </label>

              <BootstrapDisclosureFields
                value={revokeDisclosure}
                onChange={setRevokeDisclosure}
              />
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
                disabled={!walletSession || !revokeDisclosureCheck.ok || Boolean(busyAction)}
                onClick={() => {
                  const target = revokeTarget;
                  const fraud = revokeAsFraud;
                  const disc = revokeDisclosure;
                  setRevokeTarget(null);
                  void runAction(
                    fraud
                      ? "Schedule Fraud Revoke & Slash (7d)"
                      : "Schedule Revoke & Clawback (7d)",
                    encodeRevokeGrantCalldata(target.id, fraud, disc)
                  );
                }}
                className="fs-btn-danger"
              >
                <Ban className="h-3.5 w-3.5" />
                Schedule 7d Revocation
              </button>
            </div>
          </div>
        </div>
      )}

      {/* G1: Immediate Authority Veto Proposal Modal */}
      {authVetoTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          onClick={() => !busyAction && setAuthVetoTarget(null)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#DC3545] dark:text-[#F87171]">
                <Ban className="h-4 w-4" />
                <span>Authority Veto Proposal #{authVetoTarget.id}</span>
              </div>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setAuthVetoTarget(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 p-5">
              <p className="text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                Immediately vetoes voting/queued Proposal <strong>#{authVetoTarget.id}</strong>{" "}
                during the 180-day bootstrap window and emits the public reason on-chain. Cannot
                reverse already-executed awards.
              </p>
              <div>
                <label className="fs-label mb-1 block">Veto Reason (1–512 chars)</label>
                <textarea
                  rows={3}
                  maxLength={512}
                  value={authVetoReason}
                  onChange={(e) => setAuthVetoReason(e.target.value)}
                  placeholder="Provide the public on-chain rationale for vetoing this proposal..."
                  className="fs-input resize-y text-[12.5px]"
                />
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setAuthVetoTarget(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!authVetoReason.trim() || Boolean(busyAction)}
                onClick={() => {
                  const target = authVetoTarget;
                  const reason = authVetoReason.trim();
                  setAuthVetoTarget(null);
                  void runAction(
                    `Authority Veto Proposal #${target.id}`,
                    encodeAuthorityVetoProposalCalldata(target.id, reason)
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

      {/* FIP-120: Voluntary One-Way Bug Bounty Top-Up Modal (proposeBountyTopUp, k == 8) */}
      {bountyTopUpModalOpen && (() => {
        let parsedAmtWei = 0n;
        let amtErr: string | null = null;
        try {
          parsedAmtWei = parseFortToWei(bountyTopUpAmount || "0");
          const annualCap =
            bountyTopUpPool === 1
              ? 1_000_000n * 10n ** 18n
              : bountyTopUpPool === 2
                ? 540_000n * 10n ** 18n
                : 441_000n * 10n ** 18n;
          if (parsedAmtWei <= 0n) {
            amtErr = "Enter a positive FORT amount";
          } else if (parsedAmtWei > annualCap) {
            amtErr = `Exceeds Pool ${bountyTopUpPool} annual cap (${formatFort(annualCap, 0)} FORT)`;
          }
        } catch {
          amtErr = "Enter a valid FORT number";
        }
        const targetBountyProxy =
          snapshot.bugBountyProxy || BUG_BOUNTY_PROXY_ADDRESS[snapshot.chainId];
        return (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
            role="dialog"
            aria-modal="true"
            onClick={() => !busyAction && setBountyTopUpModalOpen(false)}
          >
            <div
              className="w-full max-w-md rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
                <div className="flex items-center gap-2 text-[14px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Propose Bug Bounty Top-Up (k == 8)</span>
                </div>
                <button
                  type="button"
                  disabled={Boolean(busyAction)}
                  onClick={() => setBountyTopUpModalOpen(false)}
                  className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="space-y-3.5 p-5 text-[12.5px]">
                <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                  Submits a voluntary, <strong>one-way</strong> governance proposal (
                  <code className="font-mono">proposeBountyTopUp</code>) to transfer FORT from a
                  DAO pool into{" "}
                  <code className="font-mono">FortitudeBugBountyProxy</code> (
                  <a
                    href={BUG_BOUNTY_PORTAL_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="fs-link font-medium"
                  >
                    bounty.fortitude.grexie.com
                  </a>
                  ) after reputation voting &amp; timelock.
                </p>

                <div>
                  <label className="fs-label mb-1 block">Source DAO Pool</label>
                  <select
                    value={bountyTopUpPool}
                    onChange={(e) => setBountyTopUpPool(Number(e.target.value) as 1 | 2 | 3)}
                    className="fs-select text-[12.5px]"
                  >
                    <option value={3}>
                      Pool 3: Security Audits &amp; Research — Recommended (Avail:{" "}
                      {formatFort(snapshot.pools[3].available, 0)} FORT)
                    </option>
                    <option value={1}>
                      Pool 1: Ecosystem Development (Avail:{" "}
                      {formatFort(snapshot.pools[1].available, 0)} FORT)
                    </option>
                    <option value={2}>
                      Pool 2: Community Adoption (Avail:{" "}
                      {formatFort(snapshot.pools[2].available, 0)} FORT)
                    </option>
                  </select>
                </div>

                <div>
                  <label className="fs-label mb-1 block">Top-Up Amount (FORT)</label>
                  <input
                    value={bountyTopUpAmount}
                    onChange={(e) => setBountyTopUpAmount(e.target.value)}
                    placeholder="25000"
                    className="fs-input font-mono"
                  />
                  {amtErr && (
                    <div className="mt-1 text-[11.5px] font-medium text-[#B91C1C] dark:text-[#FCA5A5]">
                      {amtErr}
                    </div>
                  )}
                </div>

                <div>
                  <label className="fs-label mb-1.5 block">Destination Bug Bounty Bucket</label>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setBountyTopUpBucket(0)}
                      className={`rounded-lg border px-3 py-2 text-left text-[12px] font-medium ${
                        bountyTopUpBucket === 0
                          ? "border-[#D97706] bg-[#FFFBEB] text-[#92400E] dark:border-[#FBBF24] dark:bg-[#231B0B] dark:text-[#FBBF24]"
                          : "border-[#E5E5E0] dark:border-[#262932]"
                      }`}
                    >
                      <div className="font-semibold">Pre-Mainnet (0)</div>
                      <div className="text-[11px] font-normal opacity-80">
                        Testnet &amp; pre-launch findings
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => setBountyTopUpBucket(1)}
                      className={`rounded-lg border px-3 py-2 text-left text-[12px] font-medium ${
                        bountyTopUpBucket === 1
                          ? "border-[#D97706] bg-[#FFFBEB] text-[#92400E] dark:border-[#FBBF24] dark:bg-[#231B0B] dark:text-[#FBBF24]"
                          : "border-[#E5E5E0] dark:border-[#262932]"
                      }`}
                    >
                      <div className="font-semibold">Post-Mainnet (1)</div>
                      <div className="text-[11px] font-normal opacity-80">
                        Live Mainnet production findings
                      </div>
                    </button>
                  </div>
                </div>

                <div className="rounded-md border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2 font-mono text-[11px] text-[#52525B] dark:border-[#262932] dark:bg-[#0E1015] dark:text-[#9CA3AF]">
                  Target: {shortHex(targetBountyProxy, 16, 10)}
                </div>
              </div>
              <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
                <button
                  type="button"
                  disabled={Boolean(busyAction)}
                  onClick={() => setBountyTopUpModalOpen(false)}
                  className="fs-btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={Boolean(amtErr) || Boolean(busyAction)}
                  onClick={() => {
                    const pid = bountyTopUpPool;
                    const amt = parsedAmtWei;
                    const bkt = bountyTopUpBucket;
                    setBountyTopUpModalOpen(false);
                    void runAction(
                      `Propose Bug Bounty Top-Up (${formatFort(amt, 0)} FORT from Pool ${pid})`,
                      encodeProposeBountyTopUpCalldata({
                        poolId: pid,
                        amountWei: amt,
                        bucket: bkt,
                      })
                    );
                  }}
                  className="fs-btn-primary"
                >
                  Submit Top-Up Proposal
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {/* P0-3: Propose DAO Upgrade (k == 5) / Freeze (k == 6) Modal */}
      {upgradeModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          onClick={() => !busyAction && setUpgradeModalOpen(false)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-[#E5E5E0] bg-white shadow-xl dark:border-[#262932] dark:bg-[#15171C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#111113] dark:text-white">
                <Cpu className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                <span>Propose DAO Upgrade / Freeze (P0-3)</span>
              </div>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setUpgradeModalOpen(false)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 p-5 text-[12.5px]">
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setUpgradeKind(5)}
                  className={`rounded-lg border px-3 py-2 text-left font-medium ${
                    upgradeKind === 5
                      ? "border-[#4E2A9E] bg-[#F5F3FF] text-[#4E2A9E] dark:border-[#C4B5FD] dark:bg-[#19152B] dark:text-[#C4B5FD]"
                      : "border-[#E5E5E0] dark:border-[#262932]"
                  }`}
                >
                  Upgrade Impl (k=5)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUpgradeKind(6);
                    if (snapshot.proxyStatus?.implementation) {
                      setUpgradeTargetAddr(snapshot.proxyStatus.implementation);
                    }
                  }}
                  className={`rounded-lg border px-3 py-2 text-left font-medium ${
                    upgradeKind === 6
                      ? "border-[#DC3545] bg-[#FEF2F2] text-[#991B1B] dark:border-[#F87171] dark:bg-[#2A1216] dark:text-[#FCA5A5]"
                      : "border-[#E5E5E0] dark:border-[#262932]"
                  }`}
                >
                  Freeze Forever (k=6)
                </button>
              </div>
              <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
                Requires ≥50% quorum, &gt;75% approval, code-hash pinning via{" "}
                <code className="font-mono">FORTCODE</code>, a fixed{" "}
                <strong>
                  {snapshot.chainId === 4134 ? "30-day Mainnet" : "1-hour Maranaia"}
                </strong>{" "}
                timelock, and &gt;1/3 non-Grexie public veto protection.
              </p>
              <div>
                <label className="fs-label mb-1 block">
                  {upgradeKind === 5
                    ? "New Implementation Address (fort1…)"
                    : "Current Implementation to Freeze (fort1…)"}
                </label>
                <input
                  value={upgradeTargetAddr}
                  onChange={(e) => setUpgradeTargetAddr(e.target.value)}
                  placeholder="fort1..."
                  className="fs-input font-mono text-[12px]"
                />
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => setUpgradeModalOpen(false)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!isValidFortAddress(upgradeTargetAddr) || Boolean(busyAction)}
                onClick={() => {
                  const k = upgradeKind;
                  const tgt = upgradeTargetAddr.trim();
                  setUpgradeModalOpen(false);
                  void runAction(
                    k === 5 ? "Propose DAO Upgrade (k=5)" : "Propose DAO Freeze (k=6)",
                    encodeProposeGovActionCalldata({
                      kind: k,
                      targetTag40OrAddr: tgt,
                      validatorBps: 0,
                      storageUnits: 0,
                      reviewerBps: 0,
                      chainId: snapshot.chainId,
                      daoContract: snapshot.daoContract,
                    })
                  );
                }}
                className={upgradeKind === 6 ? "fs-btn-danger" : "fs-btn-primary"}
              >
                Submit Tier 4 Proposal
              </button>
            </div>
          </div>
        </div>
      )}

      <ExternalLinkWarningModal
        pending={externalLinkWarning}
        onClose={() => setExternalLinkWarning(null)}
      />

      {/* Public Report Proposal Modal */}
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
                    console.error(
                      "[grants:proposals] submitContentReport failed",
                      formatErrorDetails(e)
                    );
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
