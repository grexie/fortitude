import React, { useEffect, useMemo, useState } from "react";
import {
  Ban,
  CornerDownRight,
  Flag,
  Heart,
  MessageCircle,
  Send,
  Shield,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  UserCheck,
  Wallet,
  X,
} from "lucide-react";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import {
  cancelDiscussionSignIn,
  clearDiscussionToken,
  deleteProposalComment,
  ensureDiscussionSession,
  fetchDiscussionMe,
  getSavedDiscussionToken,
  isSignInCancelledError,
  markDiscussionAuthenticated,
  modBlockUser,
  modGrantModerator,
  modListBlocked,
  modListModerators,
  modListReports,
  modResolveReport,
  modRevokeModerator,
  modUnblockUser,
  postProposalComment,
  submitContentReport,
  subscribeDiscussionSignIn,
  toggleCommentLike,
  type BlockedUserRecord,
  type CommentStance,
  type ContentReportRecord,
  type ModeratorRecord,
  type ProposalComment,
  type ReportCategory,
} from "../api/commentsApi";
import {
  NETWORKS,
  type DaoStateSnapshot,
  type GrantProposal,
  type ParticipantRecord,
} from "../api/types";
import type { HoneypotSession } from "../wallet/honeypot";
import { LinkifiedText } from "./ExternalLinkGuard";

interface CommentsFeedProps {
  chainId: number;
  proposal: GrantProposal;
  snapshot: DaoStateSnapshot;
  comments: ProposalComment[];
  hiddenReportedCount?: number;
  loading: boolean;
  walletSession: HoneypotSession | null;
  myParticipant: ParticipantRecord | null;
  isBootstrapAuthority?: boolean;
  onConnectWallet: () => void;
  onCommentsChange: (next: ProposalComment[]) => void;
  onDiscussionAuthenticated?: (token: string) => void;
  onOpenExternalLink: (url: string, source: string) => void;
  onModerationChanged?: () => void;
}

const AVATAR_GRADIENTS = [
  "from-[#6D28D9] to-[#4E2A9E]",
  "from-[#059669] to-[#0D9488]",
  "from-[#2563EB] to-[#4F46E5]",
  "from-[#D97706] to-[#EA580C]",
  "from-[#DB2777] to-[#9333EA]",
  "from-[#0891B2] to-[#2563EB]",
  "from-[#E11D48] to-[#F43F5E]",
  "from-[#4F46E5] to-[#7C3AED]",
];

function avatarGradientFor(addr: string): string {
  let h = 0;
  for (let i = 0; i < addr.length; i++) {
    h = (h * 31 + addr.charCodeAt(i)) >>> 0;
  }
  return AVATAR_GRADIENTS[h % AVATAR_GRADIENTS.length];
}

function initialsFor(handle: string, authorId: string): string {
  const clean = handle.trim();
  if (clean.length >= 2) {
    const parts = clean.split(/[\s._-]+/).filter(Boolean);
    if (parts.length >= 2) {
      return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase();
  }
  if (clean.length === 1) return clean.toUpperCase();
  const tail = authorId.replace(/^usr_/i, "");
  return tail.slice(0, 2).toUpperCase() || "FG";
}

function formatRelativeTime(tsMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
  if (diffSec < 15) return "Just now";
  if (diffSec < 60) return `${diffSec}s`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h`;
  const days = Math.floor(hr / 24);
  if (days < 7) return `${days}d`;
  const weeks = Math.floor(days / 7);
  if (weeks < 5) return `${weeks}w`;
  return new Date(tsMs).toLocaleDateString();
}

export const CommentsFeed: React.FC<CommentsFeedProps> = ({
  chainId,
  proposal,
  comments,
  hiddenReportedCount = 0,
  loading,
  walletSession,
  myParticipant,
  isBootstrapAuthority = false,
  onConnectWallet,
  onCommentsChange,
  onDiscussionAuthenticated,
  onOpenExternalLink,
  onModerationChanged,
}) => {
  const [sortMode, setSortMode] = useState<"top" | "newest" | "oldest">("top");
  const [stanceFilter, setStanceFilter] = useState<"all" | CommentStance>("all");
  const [body, setBody] = useState("");
  const [stance, setStance] = useState<CommentStance>("comment");
  const [customHandle, setCustomHandle] = useState("");
  const [replyingTo, setReplyingTo] = useState<string | null>(null);
  const [replyBody, setReplyBody] = useState("");
  const [expandedThreads, setExpandedThreads] = useState<Record<string, boolean>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [posting, setPosting] = useState(false);
  const [waitingSignIn, setWaitingSignIn] = useState(false);
  const [busyLikeId, setBusyLikeId] = useState<string | null>(null);

  useEffect(() => subscribeDiscussionSignIn(setWaitingSignIn), []);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Moderation state (Bootstrap Grant Authority & appointed Moderators)
  const [sessionIsAuthority, setSessionIsAuthority] = useState(false);
  const [sessionIsModerator, setSessionIsModerator] = useState(false);
  const [showModPanel, setShowModPanel] = useState(false);
  const [modLoading, setModLoading] = useState(false);
  const [blockedUsers, setBlockedUsers] = useState<BlockedUserRecord[]>([]);
  const [moderators, setModerators] = useState<ModeratorRecord[]>([]);
  const [openReports, setOpenReports] = useState<ContentReportRecord[]>([]);
  const [newModId, setNewModId] = useState("");
  const [newModNote, setNewModNote] = useState("");
  const [blockTarget, setBlockTarget] = useState<{
    authorId: string;
    displayName: string;
  } | null>(null);
  const [blockReason, setBlockReason] = useState("");
  const [blockPurgeExisting, setBlockPurgeExisting] = useState(true);
  const [modBusy, setModBusy] = useState(false);

  // Public Report Modal state (open to anyone — no wallet required!)
  const [reportTarget, setReportTarget] = useState<{
    commentId: string;
    displayName: string;
    excerpt: string;
  } | null>(null);
  const [reportCategory, setReportCategory] = useState<ReportCategory>("spam");
  const [reportDetails, setReportDetails] = useState("");
  const [reportBusy, setReportBusy] = useState(false);

  const canManageModerators = isBootstrapAuthority || sessionIsAuthority;
  const canModerate = canManageModerators || sessionIsModerator;

  useEffect(() => {
    let active = true;
    const tok = getSavedDiscussionToken(walletSession?.fortAddress);
    // `[DAO-015]` Query `/api/comments/auth/me` with credentials so HttpOnly cookie sessions
    // hydrate moderation/authority claims cleanly without storing tokens in localStorage.
    void fetchDiscussionMe(tok)
      .then((me) => {
        if (!active) return;
        setSessionIsAuthority(me.is_bootstrap_authority);
        setSessionIsModerator(me.is_moderator);
        if (me.authenticated && walletSession?.fortAddress) {
          markDiscussionAuthenticated(walletSession.fortAddress);
          onDiscussionAuthenticated?.("cookie");
        }
      })
      .catch((e: unknown) => {
        console.error("[grants:comments] fetchDiscussionMe failed", formatErrorDetails(e));
        if (!active) return;
        setSessionIsAuthority(false);
        setSessionIsModerator(false);
      });
    return () => {
      active = false;
    };
  }, [walletSession?.fortAddress, chainId]);

  useEffect(() => {
    setError(null);
  }, [walletSession?.sessionTopic]);

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  useEffect(() => {
    setReplyingTo(null);
    setReplyBody("");
    setConfirmDeleteId(null);
    setError(null);
  }, [proposal.id, chainId]);

  const effectiveHandle = customHandle.trim() || myParticipant?.handle || "";

  const runWithSession = async <T,>(fn: (token: string) => Promise<T>): Promise<T> => {
    if (!walletSession) {
      throw new Error("Connect your Honeypot wallet to comment or like.");
    }
    let token = await ensureDiscussionSession(walletSession, chainId);
    onDiscussionAuthenticated?.(token);
    try {
      return await fn(token);
    } catch (err: any) {
      if (err?.status === 401) {
        await clearDiscussionToken(walletSession.fortAddress);
        token = await ensureDiscussionSession(walletSession, chainId);
        onDiscussionAuthenticated?.(token);
        return await fn(token);
      }
      throw err;
    }
  };

  const handleSubmitComment = async (parentId: string | null) => {
    const text = (parentId ? replyBody : body).trim();
    if (!text) return;
    setError(null);
    setPosting(true);
    try {
      const created = await runWithSession((token) =>
        postProposalComment({
          token,
          chainId,
          proposalId: proposal.id,
          body: text,
          stance: parentId ? "comment" : stance,
          authorHandle: effectiveHandle,
          parentId,
        })
      );
      onCommentsChange([...comments, created]);
      if (parentId) {
        setReplyBody("");
        setReplyingTo(null);
        setExpandedThreads((prev) => ({ ...prev, [parentId]: true }));
      } else {
        setBody("");
        setStance("comment");
      }
    } catch (e: unknown) {
      if (!isSignInCancelledError(e)) {
        console.error("[grants:comments] postProposalComment failed", formatErrorDetails(e));
        setError(e instanceof Error ? e.message : "Could not post comment.");
      }
    } finally {
      setPosting(false);
    }
  };

  const handleLike = async (cmt: ProposalComment) => {
    if (busyLikeId === cmt.id) return;
    if (!walletSession) {
      onConnectWallet();
      return;
    }
    setError(null);
    setBusyLikeId(cmt.id);
    // Optimistic update when already authenticated
    const hasSavedToken = Boolean(getSavedDiscussionToken(walletSession.fortAddress));
    const prevComments = comments;
    if (hasSavedToken) {
      const optimisticLiked = !cmt.liked_by_me;
      const optimisticCount = Math.max(0, cmt.like_count + (optimisticLiked ? 1 : -1));
      onCommentsChange(
        comments.map((c) =>
          c.id === cmt.id ? { ...c, liked_by_me: optimisticLiked, like_count: optimisticCount } : c
        )
      );
    }
    try {
      const res = await runWithSession((token) =>
        toggleCommentLike({
          token,
          chainId,
          proposalId: proposal.id,
          commentId: cmt.id,
        })
      );
      onCommentsChange(
        prevComments.map((c) =>
          c.id === res.comment_id
            ? { ...c, liked_by_me: res.liked, like_count: res.like_count }
            : c
        )
      );
    } catch (e: unknown) {
      onCommentsChange(prevComments);
      if (!isSignInCancelledError(e)) {
        console.error("[grants:comments] toggleCommentLike failed", formatErrorDetails(e));
        setError(e instanceof Error ? e.message : "Could not toggle like.");
      }
    } finally {
      setBusyLikeId(null);
    }
  };

  const handleDelete = async (commentId: string, asModerator = false) => {
    if (deletingId === commentId) return;
    setError(null);
    setDeletingId(commentId);
    try {
      const runner = asModerator ? runWithModSession : runWithSession;
      await runner((token) =>
        deleteProposalComment({
          token,
          chainId,
          proposalId: proposal.id,
          commentId,
        })
      );
      onCommentsChange(comments.filter((c) => c.id !== commentId));
      setConfirmDeleteId(null);
    } catch (e: unknown) {
      if (!isSignInCancelledError(e)) {
        console.error("[grants:comments] deleteProposalComment failed", formatErrorDetails(e));
        setError(e instanceof Error ? e.message : "Could not delete comment.");
      }
    } finally {
      setDeletingId(null);
    }
  };

  const runWithModSession = async <T,>(fn: (token: string) => Promise<T>): Promise<T> => {
    if (!walletSession) {
      throw new Error("Connect your Honeypot wallet to moderate.");
    }
    let token = await ensureDiscussionSession(walletSession, chainId);
    onDiscussionAuthenticated?.(token);
    try {
      return await fn(token);
    } catch (err: any) {
      // Refresh session once if cached token predates Bootstrap Grant Authority claim or expired
      if (err?.status === 401 || (err?.status === 403 && isBootstrapAuthority)) {
        await clearDiscussionToken(walletSession.fortAddress);
        token = await ensureDiscussionSession(walletSession, chainId);
        onDiscussionAuthenticated?.(token);
        return await fn(token);
      }
      throw err;
    }
  };

  const loadModerationLists = async () => {
    if (!canModerate || !walletSession) return;
    setModLoading(true);
    setError(null);
    try {
      const [blocked, reports] = await Promise.all([
        runWithModSession((tok) => modListBlocked(chainId, tok)),
        runWithModSession((tok) => modListReports(chainId, tok, "open")),
      ]);
      setBlockedUsers(blocked);
      setOpenReports(reports);
      if (canManageModerators) {
        const mods = await runWithModSession((tok) => modListModerators(chainId, tok));
        setModerators(mods);
      }
    } catch (e: unknown) {
      console.error("[grants:comments] loadModerationLists failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to load moderation lists.");
    } finally {
      setModLoading(false);
    }
  };

  const handleSubmitReport = async () => {
    if (!reportTarget) return;
    setError(null);
    setNotice(null);
    setReportBusy(true);
    try {
      const savedTok = getSavedDiscussionToken(walletSession?.fortAddress);
      const res = await submitContentReport({
        chainId,
        proposalId: proposal.id,
        commentId: reportTarget.commentId,
        category: reportCategory,
        details: reportDetails.trim(),
        token: savedTok,
      });
      if (res.muted_author_id) {
        const mutedId = res.muted_author_id;
        const mutedCommentIds = new Set(
          comments.filter((c) => c.author_id === mutedId).map((c) => c.id)
        );
        onCommentsChange(
          comments.filter(
            (c) =>
              c.author_id !== mutedId &&
              (!c.parent_id || !mutedCommentIds.has(c.parent_id))
          )
        );
      }
      setNotice(
        res.duplicate
          ? res.message || "You have already reported this comment."
          : "Report submitted — comments from this user are temporarily hidden from your view until a moderator actions your report."
      );
      setReportTarget(null);
      setReportDetails("");
      onModerationChanged?.();
      if (showModPanel && canModerate) void loadModerationLists();
    } catch (e: unknown) {
      console.error("[grants:comments] submitContentReport failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Could not submit report.");
    } finally {
      setReportBusy(false);
    }
  };

  const handleResolveReport = async (
    report: ContentReportRecord,
    action: "dismiss" | "delete_comment" | "block_and_purge"
  ) => {
    setError(null);
    setNotice(null);
    setModBusy(true);
    try {
      await runWithModSession((tok) =>
        modResolveReport({
          token: tok,
          chainId,
          reportId: report.id,
          action,
          reason: `Reported as ${report.category}`,
        })
      );
      setOpenReports((prev) => prev.filter((r) => r.id !== report.id));
      if (action === "delete_comment" && report.comment_id) {
        onCommentsChange(comments.filter((c) => c.id !== report.comment_id));
      } else if (action === "block_and_purge" && report.target_author_id) {
        onCommentsChange(comments.filter((c) => c.author_id !== report.target_author_id));
      }
      setNotice(
        action === "dismiss"
          ? `Dismissed report ${report.id}.`
          : action === "delete_comment"
            ? `Deleted reported comment and closed report ${report.id}.`
            : `Blocked user and bulk-purged all their comments/likes/reactions.`
      );
      onModerationChanged?.();
      void loadModerationLists();
    } catch (e: unknown) {
      console.error("[grants:comments] modResolveReport failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to act on report.");
    } finally {
      setModBusy(false);
    }
  };

  const handleConfirmBlockUser = async () => {
    if (!blockTarget) return;
    setError(null);
    setNotice(null);
    setModBusy(true);
    try {
      const res = await runWithModSession((tok) =>
        modBlockUser({
          token: tok,
          chainId,
          authorId: blockTarget.authorId,
          reason: blockReason.trim(),
          purgeExisting: blockPurgeExisting,
        })
      );
      if (blockPurgeExisting) {
        onCommentsChange(comments.filter((c) => c.author_id !== blockTarget.authorId));
      }
      setNotice(
        `Blocked ${blockTarget.displayName} (${res.author_id})` +
          (blockPurgeExisting
            ? ` — purged ${res.purged.comments} comments, ${res.purged.comment_likes} comment likes, and ${res.purged.proposal_reactions} proposal reactions.`
            : ".")
      );
      setBlockTarget(null);
      setBlockReason("");
      onModerationChanged?.();
      if (showModPanel) void loadModerationLists();
    } catch (e: unknown) {
      console.error("[grants:comments] modBlockUser failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to block user.");
    } finally {
      setModBusy(false);
    }
  };

  const handleUnblockUser = async (authorId: string) => {
    setError(null);
    setNotice(null);
    setModBusy(true);
    try {
      await runWithModSession((tok) => modUnblockUser({ token: tok, chainId, authorId }));
      setBlockedUsers((prev) => prev.filter((u) => u.author_id !== authorId));
      setNotice(`Unblocked ${authorId}.`);
    } catch (e: unknown) {
      console.error("[grants:comments] modUnblockUser failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to unblock user.");
    } finally {
      setModBusy(false);
    }
  };

  const handleGrantModerator = async (authorId: string, note = "") => {
    setError(null);
    setNotice(null);
    setModBusy(true);
    try {
      await runWithModSession((tok) =>
        modGrantModerator({ token: tok, chainId, authorId: authorId.trim(), note: note.trim() })
      );
      setNewModId("");
      setNewModNote("");
      setNotice(`Granted moderation privileges to ${authorId.trim()}.`);
      if (showModPanel) void loadModerationLists();
    } catch (e: unknown) {
      console.error("[grants:comments] modGrantModerator failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to grant moderator privileges.");
    } finally {
      setModBusy(false);
    }
  };

  const handleRevokeModerator = async (authorId: string) => {
    setError(null);
    setNotice(null);
    setModBusy(true);
    try {
      await runWithModSession((tok) => modRevokeModerator({ token: tok, chainId, authorId }));
      setModerators((prev) => prev.filter((m) => m.author_id !== authorId));
      setNotice(`Revoked moderation privileges from ${authorId}.`);
    } catch (e: unknown) {
      console.error("[grants:comments] modRevokeModerator failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Failed to revoke moderator privileges.");
    } finally {
      setModBusy(false);
    }
  };

  const { topLevel, repliesByParent, approveCount, rejectCount } = useMemo(() => {
    const repliesMap = new Map<string, ProposalComment[]>();
    const roots: ProposalComment[] = [];
    let appCnt = 0;
    let rejCnt = 0;

    for (const c of comments) {
      if (c.stance === "approve") appCnt++;
      if (c.stance === "reject") rejCnt++;
      if (c.parent_id) {
        const list = repliesMap.get(c.parent_id) ?? [];
        list.push(c);
        repliesMap.set(c.parent_id, list);
      } else {
        roots.push(c);
      }
    }

    for (const list of repliesMap.values()) {
      list.sort((a, b) => a.created_at_ms - b.created_at_ms);
    }

    const filteredRoots = roots.filter((c) =>
      stanceFilter === "all" ? true : c.stance === stanceFilter
    );

    filteredRoots.sort((a, b) => {
      if (sortMode === "top") {
        if (b.like_count !== a.like_count) return b.like_count - a.like_count;
        return b.created_at_ms - a.created_at_ms;
      }
      if (sortMode === "newest") return b.created_at_ms - a.created_at_ms;
      return a.created_at_ms - b.created_at_ms;
    });

    return {
      topLevel: filteredRoots,
      repliesByParent: repliesMap,
      approveCount: appCnt,
      rejectCount: rejCnt,
    };
  }, [comments, sortMode, stanceFilter]);

  const renderStancePill = (s: CommentStance) => {
    if (s === "approve") {
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-[#DCFCE7] px-2 py-0.5 text-[10.5px] font-semibold text-[#15803D] dark:bg-[#123322] dark:text-[#6EE7B7]">
          <ThumbsUp className="h-2.5 w-2.5" />
          Approving
        </span>
      );
    }
    if (s === "reject") {
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-[#FEE2E2] px-2 py-0.5 text-[10.5px] font-semibold text-[#B91C1C] dark:bg-[#3A161A] dark:text-[#FCA5A5]">
          <ThumbsDown className="h-2.5 w-2.5" />
          Rejecting
        </span>
      );
    }
    return null;
  };

  const renderCommentItem = (c: ProposalComment, isReply = false) => {
    const isMine = Boolean(c.is_mine);
    const pseudonymousTag = c.author_id.replace(/^usr_/i, "").slice(0, 6);
    const displayName = c.author_handle || `Member #${pseudonymousTag}`;
    const replies = isReply ? [] : repliesByParent.get(c.id) ?? [];
    const showAllReplies = Boolean(expandedThreads[c.id]) || replies.length <= 2;
    const visibleReplies = showAllReplies ? replies : replies.slice(0, 1);

    return (
      <div key={c.id} className={isReply ? "pt-2.5" : "py-3.5"}>
        <div className="flex items-start gap-2.5">
          {/* Avatar */}
          <div
            data-pii="true"
            className={`ph-no-capture flex shrink-0 items-center justify-center rounded-full bg-gradient-to-br font-semibold text-white shadow-xs ${avatarGradientFor(
              c.author_id
            )} ${isReply ? "h-7 w-7 text-[10.5px]" : "h-8 w-8 text-[11px]"}`}
          >
            {initialsFor(c.author_handle, c.author_id)}
          </div>

          {/* Content Bubble */}
          <div className="min-w-0 flex-1">
            <div className="rounded-2xl bg-[#F5F5F2] px-3.5 py-2.5 dark:bg-[#171A21]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  data-pii="true"
                  className="ph-no-capture text-[12.5px] font-semibold text-[#111113] dark:text-white"
                >
                  {displayName}
                </span>
                {renderStancePill(c.stance)}
              </div>
              <p className="mt-1 whitespace-pre-wrap break-words text-[13px] leading-[1.45] text-[#27272A] dark:text-[#E4E4E7]">
                <LinkifiedText
                  text={c.body}
                  explorerUrl={
                    chainId === 4134 ? NETWORKS[4134].explorerUrl : NETWORKS[4314].explorerUrl
                  }
                  onOpenLink={(url) => onOpenExternalLink(url, "Proposal Comment")}
                />
              </p>
            </div>

            {/* Social Action Row: Timestamp · Like · Reply · Delete */}
            <div className="mt-1 flex flex-wrap items-center gap-3.5 pl-2 text-[11.5px] font-medium text-[#71717A] dark:text-[#8B949E]">
              <span title={new Date(c.created_at_ms).toLocaleString()}>
                {formatRelativeTime(c.created_at_ms, nowMs)}
              </span>

              <button
                type="button"
                disabled={busyLikeId === c.id}
                onClick={() => void handleLike(c)}
                className={`inline-flex items-center gap-1 transition-transform active:scale-125 ${
                  c.liked_by_me
                    ? "font-semibold text-[#E11D48] dark:text-[#FB7185]"
                    : "hover:text-[#E11D48] dark:hover:text-[#FB7185]"
                }`}
              >
                <Heart
                  className={`h-3.5 w-3.5 ${c.liked_by_me ? "fill-current" : ""}`}
                />
                <span>{c.like_count > 0 ? c.like_count : "Like"}</span>
              </button>

              {!isReply && (
                <button
                  type="button"
                  onClick={() => {
                    if (!walletSession) {
                      onConnectWallet();
                      return;
                    }
                    setReplyingTo((cur) => (cur === c.id ? null : c.id));
                    setReplyBody("");
                  }}
                  className="hover:text-[#111113] dark:hover:text-white"
                >
                  Reply
                </button>
              )}

              {(isMine || canModerate) &&
                (confirmDeleteId === c.id ? (
                  <span className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={deletingId === c.id}
                      onClick={() => void handleDelete(c.id, !isMine && canModerate)}
                      className="font-semibold text-[#DC2626] hover:underline disabled:opacity-60 dark:text-[#F87171]"
                    >
                      {deletingId === c.id
                        ? waitingSignIn
                          ? "Approve in Honeypot…"
                          : "Deleting…"
                        : "Confirm delete"}
                    </button>
                    {deletingId !== c.id && (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(null)}
                        className="hover:underline"
                      >
                        Cancel
                      </button>
                    )}
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(c.id)}
                    className="inline-flex items-center gap-0.5 hover:text-[#DC2626] dark:hover:text-[#F87171]"
                    title={isMine ? "Delete your comment" : "Delete comment (moderator)"}
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete
                  </button>
                ))}

              {!isMine && (
                <button
                  type="button"
                  onClick={() => {
                    setReportCategory("phishing");
                    setReportDetails("");
                    setReportTarget({
                      commentId: c.id,
                      displayName,
                      excerpt: c.body.slice(0, 140),
                    });
                  }}
                  className="inline-flex items-center gap-0.5 hover:text-[#B45309] dark:hover:text-[#FBBF24]"
                  title="Report this comment (offensive, spam, phishing)"
                >
                  <Flag className="h-3 w-3" />
                  Report
                </button>
              )}

              {!isMine && canModerate && (
                <button
                  type="button"
                  onClick={() => {
                    setBlockReason("");
                    setBlockPurgeExisting(true);
                    setBlockTarget({ authorId: c.author_id, displayName });
                  }}
                  data-pii="true"
                  className="ph-no-capture inline-flex items-center gap-0.5 hover:text-[#DC2626] dark:hover:text-[#F87171]"
                  title="Block user and purge all their comments and likes/dislikes"
                >
                  <Ban className="h-3 w-3" />
                  Block &amp; Purge
                </button>
              )}

              {!isMine && canManageModerators && (
                <button
                  type="button"
                  disabled={modBusy}
                  onClick={() => void handleGrantModerator(c.author_id, displayName)}
                  data-pii="true"
                  className="ph-no-capture inline-flex items-center gap-0.5 hover:text-[#4E2A9E] dark:hover:text-[#A78BFA]"
                  title="Grant discussion moderation privileges to this user"
                >
                  <UserCheck className="h-3 w-3" />
                  Make Mod
                </button>
              )}
            </div>

            {/* Inline Reply Composer */}
            {!isReply && replyingTo === c.id && walletSession && (
              <div className="mt-2.5 flex items-start gap-2 pl-1">
                <CornerDownRight className="mt-2 h-3.5 w-3.5 shrink-0 text-[#A1A1AA]" />
                <div className="flex flex-1 gap-1.5">
                  <input
                    value={replyBody}
                    onChange={(e) => setReplyBody(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey) {
                        e.preventDefault();
                        void handleSubmitComment(c.id);
                      }
                    }}
                    placeholder={`Reply to ${displayName}…`}
                    maxLength={2000}
                    className="fs-input h-8 flex-1 rounded-full px-3 py-0 text-[12.5px]"
                    autoFocus
                  />
                  <button
                    type="button"
                    disabled={posting || !replyBody.trim()}
                    onClick={() => void handleSubmitComment(c.id)}
                    className="fs-btn-primary h-8 rounded-full px-3 text-[12px]"
                  >
                    <Send className="h-3 w-3" />
                  </button>
                </div>
              </div>
            )}

            {/* Threaded Replies */}
            {!isReply && replies.length > 0 && (
              <div className="mt-1.5 border-l-2 border-[#E5E5E0] pl-3 dark:border-[#262932]">
                {visibleReplies.map((r) => renderCommentItem(r, true))}
                {!showAllReplies && (
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedThreads((prev) => ({ ...prev, [c.id]: true }))
                    }
                    className="mt-1.5 text-[11.5px] font-semibold text-[#4E2A9E] hover:underline dark:text-[#A78BFA]"
                  >
                    View {replies.length - visibleReplies.length} more{" "}
                    {replies.length - visibleReplies.length === 1 ? "reply" : "replies"}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  };

  const hasAuthToken = Boolean(getSavedDiscussionToken(walletSession?.fortAddress));

  return (
    <div className="fs-card overflow-hidden">
      {/* Header & Sort/Filter Controls */}
      <div className="fs-card-header flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <MessageCircle className="h-4 w-4 text-[#4E2A9E] dark:text-[#A78BFA]" />
          <span className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
            Discussion
          </span>
          <span className="rounded-full bg-[#F4F4F5] px-2 py-0.5 font-mono text-[11px] font-medium text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
            {comments.length}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
          {canModerate && (
            <button
              type="button"
              onClick={() => {
                const next = !showModPanel;
                setShowModPanel(next);
                if (next) void loadModerationLists();
              }}
              className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 font-medium transition-colors ${
                showModPanel
                  ? "border-[#4E2A9E] bg-[#EDE9FE] text-[#4E2A9E] dark:border-[#7C3AED] dark:bg-[#2A204A] dark:text-[#C4B5FD]"
                  : "border-[#E5E5E0] text-[#52525B] hover:bg-[#F4F4F5] dark:border-[#262932] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129]"
              }`}
            >
              <Shield className="h-3 w-3" />
              Moderation
            </button>
          )}
          {(["top", "newest", "oldest"] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setSortMode(m)}
              className={`rounded-md px-2 py-1 font-medium capitalize transition-colors ${
                sortMode === m
                  ? "bg-[#111113] text-white dark:bg-white dark:text-[#111113]"
                  : "text-[#71717A] hover:bg-[#F4F4F5] dark:text-[#8B949E] dark:hover:bg-[#1E2129]"
              }`}
            >
              {m}
            </button>
          ))}
        </div>
      </div>

      <div className="p-4">
        {/* Optional stance filter strip when there are stance-tagged comments */}
        {(approveCount > 0 || rejectCount > 0) && (
          <div className="mb-3 flex flex-wrap items-center gap-1.5 text-[11.5px]">
            <button
              type="button"
              onClick={() => setStanceFilter("all")}
              className={`rounded-full border px-2.5 py-0.5 font-medium transition-colors ${
                stanceFilter === "all"
                  ? "border-[#111113] bg-[#111113] text-white dark:border-white dark:bg-white dark:text-[#111113]"
                  : "border-[#E5E5E0] text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#A1A1AA] dark:hover:bg-[#171A21]"
              }`}
            >
              All ({comments.length})
            </button>
            <button
              type="button"
              onClick={() => setStanceFilter("approve")}
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-medium transition-colors ${
                stanceFilter === "approve"
                  ? "border-[#15803D] bg-[#DCFCE7] text-[#15803D] dark:border-[#34D399] dark:bg-[#123322] dark:text-[#6EE7B7]"
                  : "border-[#E5E5E0] text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#A1A1AA] dark:hover:bg-[#171A21]"
              }`}
            >
              <ThumbsUp className="h-3 w-3" /> Approving ({approveCount})
            </button>
            <button
              type="button"
              onClick={() => setStanceFilter("reject")}
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-medium transition-colors ${
                stanceFilter === "reject"
                  ? "border-[#B91C1C] bg-[#FEE2E2] text-[#B91C1C] dark:border-[#F87171] dark:bg-[#3A161A] dark:text-[#FCA5A5]"
                  : "border-[#E5E5E0] text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#A1A1AA] dark:hover:bg-[#171A21]"
              }`}
            >
              <ThumbsDown className="h-3 w-3" /> Rejecting ({rejectCount})
            </button>
          </div>
        )}

        {notice && (
          <div className="mb-3 rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-3 py-2 text-[12px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
            {notice}
          </div>
        )}

        {hiddenReportedCount > 0 && (
          <div className="mb-3 flex items-center gap-2 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2 text-[11.5px] text-[#52525B] dark:border-[#23272F] dark:bg-[#12141A] dark:text-[#A1A1AA]">
            <Flag className="h-3.5 w-3.5 shrink-0 text-[#B45309] dark:text-[#FBBF24]" />
            <span>
              {hiddenReportedCount}{" "}
              {hiddenReportedCount === 1 ? "comment" : "comments"} temporarily hidden from your
              view while your report is pending moderator action.
            </span>
          </div>
        )}

        {error && (
          <div className="mb-3 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-3 py-2 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
            {error}
          </div>
        )}

        {/* Bootstrap Grant Authority / Moderator Drawer */}
        {canModerate && showModPanel && (
          <div
            data-pii="true"
            className="ph-no-capture mb-4 space-y-3 rounded-xl border border-[#DDD6FE] bg-[#FAF5FF] p-3.5 text-[12px] dark:border-[#312456] dark:bg-[#151126]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                <Shield className="h-3.5 w-3.5" />
                {canManageModerators ? "Bootstrap Grant Authority Moderation" : "Moderator Controls"}
              </span>
              <button
                type="button"
                disabled={modLoading}
                onClick={() => void loadModerationLists()}
                className="text-[11px] font-medium text-[#52525B] hover:underline dark:text-[#A1A1AA]"
              >
                {modLoading ? "Refreshing…" : "Refresh"}
              </button>
            </div>

            <div>
              <div className="mb-1.5 font-medium text-[#27272A] dark:text-[#E4E4E7]">
                Open Reports ({openReports.length})
              </div>
              {openReports.length === 0 ? (
                <div className="text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                  No open community reports.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {openReports.map((r) => (
                    <div
                      key={r.id}
                      className="rounded-lg border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#101218]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              r.category === "phishing" || r.category === "scam"
                                ? "bg-[#FEE2E2] text-[#B91C1C] dark:bg-[#3A161A] dark:text-[#FCA5A5]"
                                : r.category === "offensive"
                                  ? "bg-[#FEF3C7] text-[#92400E] dark:bg-[#3A280A] dark:text-[#FCD34D]"
                                  : "bg-[#F4F4F5] text-[#52525B] dark:bg-[#1F232C] dark:text-[#A1A1AA]"
                            }`}
                          >
                            {r.category}
                          </span>
                          <span className="font-mono text-[11px] text-[#52525B] dark:text-[#A1A1AA]">
                            Proposal #{r.proposal_id}
                            {r.target_type === "comment" && r.comment_id ? ` · ${r.comment_id}` : ""}
                          </span>
                          {r.target_author_id && (
                            <span className="font-mono text-[10.5px] text-[#71717A]">
                              ({r.target_author_id})
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          {r.target_type === "comment" && r.comment_id && (
                            <button
                              type="button"
                              disabled={modBusy}
                              onClick={() => void handleResolveReport(r, "delete_comment")}
                              className="fs-btn-secondary py-0.5 text-[10.5px]"
                            >
                              Delete Comment
                            </button>
                          )}
                          {r.target_author_id && (
                            <button
                              type="button"
                              disabled={modBusy}
                              onClick={() => void handleResolveReport(r, "block_and_purge")}
                              className="fs-btn-danger py-0.5 text-[10.5px]"
                            >
                              Block &amp; Purge
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={modBusy}
                            onClick={() => void handleResolveReport(r, "dismiss")}
                            className="fs-btn-secondary py-0.5 text-[10.5px]"
                          >
                            Dismiss
                          </button>
                        </div>
                      </div>
                      {r.target_excerpt && (
                        <div className="mt-1 truncate text-[11.5px] text-[#3F3F46] dark:text-[#D4D4D8]">
                          &ldquo;{r.target_excerpt}&rdquo;
                        </div>
                      )}
                      {r.details && (
                        <div className="mt-0.5 text-[11px] text-[#71717A] dark:text-[#9CA3AF]">
                          Note: {r.details}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-[#E9D5FF] pt-3 dark:border-[#2A204A]">
              <div className="mb-1.5 font-medium text-[#27272A] dark:text-[#E4E4E7]">
                Blocked Users ({blockedUsers.length})
              </div>
              {blockedUsers.length === 0 ? (
                <div className="text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                  No blocked users on this network.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {blockedUsers.map((u) => (
                    <div
                      key={u.author_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] bg-white px-2.5 py-1.5 dark:border-[#262932] dark:bg-[#101218]"
                    >
                      <div className="min-w-0">
                        <span className="font-mono text-[11.5px] font-semibold text-[#111113] dark:text-white">
                          {u.author_id}
                        </span>
                        {u.reason && (
                          <span className="ml-2 text-[11px] text-[#71717A] dark:text-[#9CA3AF]">
                            — {u.reason}
                          </span>
                        )}
                        <div className="text-[10.5px] text-[#71717A] dark:text-[#8B949E]">
                          Purged {u.purged_comments} comments · {u.purged_comment_likes} likes ·{" "}
                          {u.purged_proposal_reactions} reactions
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={modBusy}
                        onClick={() => void handleUnblockUser(u.author_id)}
                        className="fs-btn-secondary py-1 text-[11px]"
                      >
                        Unblock
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {canManageModerators && (
              <div className="border-t border-[#E9D5FF] pt-3 dark:border-[#2A204A]">
                <div className="mb-1.5 font-medium text-[#27272A] dark:text-[#E4E4E7]">
                  Appointed Moderators ({moderators.length})
                </div>
                <div className="mb-2 flex flex-wrap gap-1.5">
                  <input
                    value={newModId}
                    onChange={(e) => setNewModId(e.target.value)}
                    placeholder="usr_... author ID"
                    className="fs-input h-7 flex-1 font-mono text-[11.5px]"
                  />
                  <input
                    value={newModNote}
                    onChange={(e) => setNewModNote(e.target.value)}
                    placeholder="Note (optional)"
                    className="fs-input h-7 w-36 text-[11.5px]"
                  />
                  <button
                    type="button"
                    disabled={modBusy || !newModId.trim()}
                    onClick={() => void handleGrantModerator(newModId, newModNote)}
                    className="fs-btn-primary h-7 px-2.5 text-[11px]"
                  >
                    Grant Mod
                  </button>
                </div>
                {moderators.length > 0 && (
                  <div className="space-y-1.5">
                    {moderators.map((m) => (
                      <div
                        key={m.author_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] bg-white px-2.5 py-1.5 dark:border-[#262932] dark:bg-[#101218]"
                      >
                        <div>
                          <span className="font-mono text-[11.5px] font-semibold text-[#111113] dark:text-white">
                            {m.author_id}
                          </span>
                          {m.note && (
                            <span className="ml-2 text-[11px] text-[#71717A] dark:text-[#9CA3AF]">
                              — {m.note}
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          disabled={modBusy}
                          onClick={() => void handleRevokeModerator(m.author_id)}
                          className="fs-btn-danger py-1 text-[11px]"
                        >
                          Revoke
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Composer */}
        {walletSession ? (
          <div className="mb-4 rounded-xl border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#23272F] dark:bg-[#12141A]">
            <div className="flex items-start gap-2.5">
              <div
                data-pii="true"
                className={`ph-no-capture flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-gradient-to-br text-[11px] font-semibold text-white ${avatarGradientFor(
                  walletSession.fortAddress
                )}`}
              >
                {initialsFor(effectiveHandle, walletSession.fortAddress)}
              </div>

              <div className="min-w-0 flex-1 space-y-2">
                {/* Stance Selector + Optional Nickname */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
                    <button
                      type="button"
                      onClick={() => setStance("comment")}
                      className={`rounded-full px-2.5 py-0.5 font-medium transition-colors ${
                        stance === "comment"
                          ? "bg-[#111113] text-white dark:bg-white dark:text-[#111113]"
                          : "bg-[#EAEAE6] text-[#52525B] hover:bg-[#DFDFDA] dark:bg-[#1F232C] dark:text-[#A1A1AA]"
                      }`}
                    >
                      Comment
                    </button>
                    <button
                      type="button"
                      onClick={() => setStance("approve")}
                      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-medium transition-colors ${
                        stance === "approve"
                          ? "bg-[#15803D] text-white dark:bg-[#16A34A]"
                          : "bg-[#EAEAE6] text-[#52525B] hover:bg-[#DCFCE7] hover:text-[#15803D] dark:bg-[#1F232C] dark:text-[#A1A1AA]"
                      }`}
                    >
                      <ThumbsUp className="h-3 w-3" /> Approving
                    </button>
                    <button
                      type="button"
                      onClick={() => setStance("reject")}
                      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-medium transition-colors ${
                        stance === "reject"
                          ? "bg-[#DC2626] text-white dark:bg-[#EF4444]"
                          : "bg-[#EAEAE6] text-[#52525B] hover:bg-[#FEE2E2] hover:text-[#B91C1C] dark:bg-[#1F232C] dark:text-[#A1A1AA]"
                      }`}
                    >
                      <ThumbsDown className="h-3 w-3" /> Rejecting
                    </button>
                  </div>

                  {!myParticipant?.handle && (
                    <input
                      value={customHandle}
                      onChange={(e) => setCustomHandle(e.target.value)}
                      placeholder="Display name (optional)"
                      maxLength={32}
                      data-pii="true"
                      className="ph-no-capture fs-input h-7 w-40 py-0 text-[11.5px]"
                    />
                  )}
                </div>

                <textarea
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  rows={2}
                  maxLength={2000}
                  placeholder={
                    stance === "approve"
                      ? "Share why you're approving this proposal…"
                      : stance === "reject"
                        ? "Share why you're rejecting or concerned about this proposal…"
                        : "Add a comment to this proposal…"
                  }
                  className="fs-input w-full resize-y py-2 text-[13px] leading-relaxed"
                />

                {waitingSignIn && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#C7D2FE] bg-[#EEF2FF] px-3 py-2 text-[12px] text-[#3730A3] dark:border-[#312E81] dark:bg-[#1E1B4B]/60 dark:text-[#C7D2FE]">
                    <span>
                      Switch to your connected <strong>Honeypot Wallet</strong> tab to approve the free sign-in message (0 gas) — or click <strong>Reconnect Honeypot</strong> if you reloaded/closed Honeypot (the sign-in prompt will appear automatically right after).
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setError(null);
                          onConnectWallet();
                        }}
                        className="inline-flex items-center gap-1 rounded-full bg-[#4F46E5] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#4338CA]"
                      >
                        Reconnect Honeypot
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          cancelDiscussionSignIn();
                          setError(null);
                        }}
                        className="text-[11px] font-semibold text-[#4338CA] underline hover:text-[#312E81] dark:text-[#C7D2FE] dark:hover:text-white"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] text-[#71717A] dark:text-[#8B949E]">
                    {hasAuthToken
                      ? "Off-chain · Zero gas · Instant"
                      : "First post/like signs a free off-chain Honeypot message (0 gas)"}
                    {body.length > 0 ? ` · ${body.length}/2000` : ""}
                  </span>
                  <button
                    type="button"
                    disabled={posting || !body.trim()}
                    onClick={() => void handleSubmitComment(null)}
                    className="fs-btn-primary h-8 rounded-full px-3.5 text-[12px]"
                  >
                    <Send className="h-3.5 w-3.5" />
                    {posting ? (waitingSignIn ? "Approve in Honeypot…" : "Posting…") : "Post"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#E5E5E0] bg-[#FAFAF8] px-3.5 py-3 text-[12.5px] text-[#52525B] dark:border-[#23272F] dark:bg-[#12141A] dark:text-[#A1A1AA]">
            <span>
              Sign in with your <strong>Honeypot Wallet</strong> to comment, explain your vote, or
              like posts — open to everyone, even with 0 reputation.
            </span>
            <button
              type="button"
              onClick={onConnectWallet}
              className="fs-btn-primary h-8 text-[12px]"
            >
              <Wallet className="h-3.5 w-3.5" />
              Sign In with Honeypot
            </button>
          </div>
        )}

        {/* Feed */}
        {loading && comments.length === 0 ? (
          <div className="py-8 text-center text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Loading discussion…
          </div>
        ) : topLevel.length === 0 ? (
          <div className="py-8 text-center text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            {comments.length === 0
              ? "No comments yet. Be the first to share your thoughts on this proposal!"
              : "No comments match this stance filter."}
          </div>
        ) : (
          <div className="divide-y divide-[#F0F1F3] dark:divide-[#1E222A]">
            {topLevel.map((c) => renderCommentItem(c, false))}
          </div>
        )}
      </div>

      {/* Public Report Comment Modal (Anyone Can Click) */}
      {reportTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
          onClick={() => !reportBusy && setReportTarget(null)}
        >
          <div
            className="w-full max-w-md overflow-hidden rounded-xl border border-[#E5E5E0] bg-white shadow-2xl dark:border-[#242934] dark:bg-[#13161C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
                <Flag className="h-4 w-4 shrink-0" />
                <span>Report Comment</span>
              </div>
              <button
                type="button"
                disabled={reportBusy}
                onClick={() => setReportTarget(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F5F5F2] dark:hover:bg-[#1D212B]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 px-5 py-4 text-[12.5px] text-[#3F3F46] dark:text-[#D4D4D8]">
              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 text-[12px] dark:border-[#242934] dark:bg-[#0D0F14]">
                <div className="font-semibold text-[#111113] dark:text-white">
                  {reportTarget.displayName}
                </div>
                <div className="mt-0.5 line-clamp-2 text-[#52525B] dark:text-[#9CA3AF]">
                  {reportTarget.excerpt}
                </div>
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
                        reportCategory === opt.id
                          ? "border-[#4E2A9E] bg-[#F5F3FF] font-medium text-[#111113] dark:border-[#7C3AED] dark:bg-[#221A3B] dark:text-white"
                          : "border-[#E5E5E0] hover:bg-[#FAFAF8] dark:border-[#242934] dark:hover:bg-[#171A21]"
                      }`}
                    >
                      <input
                        type="radio"
                        name="report-category"
                        checked={reportCategory === opt.id}
                        onChange={() => setReportCategory(opt.id)}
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
                  value={reportDetails}
                  onChange={(e) => setReportDetails(e.target.value)}
                  rows={2}
                  maxLength={500}
                  placeholder="Optional context for moderators…"
                  className="fs-input w-full resize-y py-1.5 text-[12.5px]"
                />
              </div>

              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] px-3 py-2 text-[11.5px] text-[#52525B] dark:border-[#242934] dark:bg-[#0D0F14] dark:text-[#9CA3AF]">
                Comments from this user will be temporarily hidden from your view until a moderator
                actions your report.
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={reportBusy}
                onClick={() => setReportTarget(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={reportBusy}
                onClick={() => void handleSubmitReport()}
                className="fs-btn-primary inline-flex items-center gap-1.5"
              >
                <Flag className="h-3.5 w-3.5" />
                {reportBusy ? "Submitting…" : "Submit Report"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Block & Bulk Purge Confirmation Modal */}
      {blockTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
          onClick={() => !modBusy && setBlockTarget(null)}
        >
          <div
            data-pii="true"
            className="ph-no-capture w-full max-w-md overflow-hidden rounded-xl border border-[#E5E5E0] bg-white shadow-2xl dark:border-[#242934] dark:bg-[#13161C]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#B91C1C] dark:text-[#FCA5A5]">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>Block User &amp; Purge Activity</span>
              </div>
              <button
                type="button"
                disabled={modBusy}
                onClick={() => setBlockTarget(null)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F5F5F2] dark:hover:bg-[#1D212B]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 px-5 py-4 text-[12.5px] text-[#3F3F46] dark:text-[#D4D4D8]">
              <p>
                Block <strong>{blockTarget.displayName}</strong> (
                <code className="font-mono text-[11.5px]">{blockTarget.authorId}</code>) from
                commenting, liking/unliking comments, and liking/disliking proposals?
              </p>
              <div>
                <label className="fs-label mb-1 block">Reason (optional)</label>
                <input
                  value={blockReason}
                  onChange={(e) => setBlockReason(e.target.value)}
                  maxLength={280}
                  placeholder="e.g. spam or abusive links"
                  className="fs-input w-full text-[12.5px]"
                />
              </div>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] p-3 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                <input
                  type="checkbox"
                  checked={blockPurgeExisting}
                  onChange={(e) => setBlockPurgeExisting(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-[#DC2626]"
                />
                <span>
                  <strong>Bulk-delete all existing activity</strong> — removes all comments,
                  comment likes, and proposal likes/dislikes by this user across all proposals.
                </span>
              </label>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
              <button
                type="button"
                disabled={modBusy}
                onClick={() => setBlockTarget(null)}
                className="fs-btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={modBusy}
                onClick={() => void handleConfirmBlockUser()}
                className="fs-btn-danger inline-flex items-center gap-1.5"
              >
                <Ban className="h-3.5 w-3.5" />
                {modBusy ? "Blocking…" : blockPurgeExisting ? "Block & Purge All" : "Block User"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
