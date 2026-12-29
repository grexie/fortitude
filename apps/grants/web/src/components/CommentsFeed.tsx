import React, { useEffect, useMemo, useState } from "react";
import {
  CornerDownRight,
  Heart,
  MessageCircle,
  Send,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  Wallet,
} from "lucide-react";
import {
  clearDiscussionToken,
  deleteProposalComment,
  ensureDiscussionSession,
  getSavedDiscussionToken,
  postProposalComment,
  toggleCommentLike,
  type CommentStance,
  type ProposalComment,
} from "../api/commentsApi";
import type { DaoStateSnapshot, GrantProposal, ParticipantRecord } from "../api/types";
import { shortHex } from "../codec/fip4";
import type { HoneypotSession } from "../wallet/honeypot";

interface CommentsFeedProps {
  chainId: number;
  proposal: GrantProposal;
  snapshot: DaoStateSnapshot;
  comments: ProposalComment[];
  loading: boolean;
  walletSession: HoneypotSession | null;
  myParticipant: ParticipantRecord | null;
  onConnectWallet: () => void;
  onCommentsChange: (next: ProposalComment[]) => void;
  onDiscussionAuthenticated?: (token: string) => void;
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

function initialsFor(handle: string, addr: string): string {
  const clean = handle.trim();
  if (clean.length >= 2) {
    const parts = clean.split(/[\s._-]+/).filter(Boolean);
    if (parts.length >= 2) {
      return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase();
  }
  if (clean.length === 1) return clean.toUpperCase();
  const tail = addr.replace(/^fort1/i, "");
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
  snapshot,
  comments,
  loading,
  walletSession,
  myParticipant,
  onConnectWallet,
  onCommentsChange,
  onDiscussionAuthenticated,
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
  const [posting, setPosting] = useState(false);
  const [busyLikeId, setBusyLikeId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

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
  const myAddrLower = walletSession?.fortAddress?.toLowerCase() ?? "";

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
        clearDiscussionToken(walletSession.fortAddress);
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
      setError(e instanceof Error ? e.message : "Could not post comment.");
    } finally {
      setPosting(false);
    }
  };

  const handleLike = async (cmt: ProposalComment) => {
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
      setError(e instanceof Error ? e.message : "Could not toggle like.");
    } finally {
      setBusyLikeId(null);
    }
  };

  const handleDelete = async (commentId: string) => {
    setError(null);
    try {
      await runWithSession((token) =>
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
      setError(e instanceof Error ? e.message : "Could not delete comment.");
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

  const participantByHandle = useMemo(() => {
    const map = new Map<string, ParticipantRecord>();
    for (const p of snapshot.participants) {
      if (p.handle) map.set(p.handle.toLowerCase(), p);
    }
    return map;
  }, [snapshot.participants]);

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
    const isMine = Boolean(myAddrLower && c.author_address.toLowerCase() === myAddrLower);
    const matchedParticipant = c.author_handle
      ? participantByHandle.get(c.author_handle.toLowerCase())
      : undefined;
    const isApplicant =
      Boolean(proposal.applicantHandle) &&
      Boolean(c.author_handle) &&
      c.author_handle.toLowerCase() === (proposal.applicantHandle ?? "").toLowerCase();
    const displayName = c.author_handle || shortHex(c.author_address, 10, 6);
    const replies = isReply ? [] : repliesByParent.get(c.id) ?? [];
    const showAllReplies = Boolean(expandedThreads[c.id]) || replies.length <= 2;
    const visibleReplies = showAllReplies ? replies : replies.slice(0, 1);

    return (
      <div key={c.id} className={isReply ? "pt-2.5" : "py-3.5"}>
        <div className="flex items-start gap-2.5">
          {/* Avatar */}
          <div
            className={`flex shrink-0 items-center justify-center rounded-full bg-gradient-to-br font-semibold text-white shadow-xs ${avatarGradientFor(
              c.author_address
            )} ${isReply ? "h-7 w-7 text-[10.5px]" : "h-8 w-8 text-[11px]"}`}
            title={c.author_address}
          >
            {initialsFor(c.author_handle, c.author_address)}
          </div>

          {/* Content Bubble */}
          <div className="min-w-0 flex-1">
            <div className="rounded-2xl bg-[#F5F5F2] px-3.5 py-2.5 dark:bg-[#171A21]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                  {displayName}
                </span>
                {c.author_handle && (
                  <span className="font-mono text-[10.5px] text-[#71717A] dark:text-[#8B949E]">
                    {shortHex(c.author_address, 7, 4)}
                  </span>
                )}
                {isApplicant && (
                  <span className="rounded-full bg-[#EDE9FE] px-1.5 py-0.5 text-[10px] font-semibold text-[#5B21B6] dark:bg-[#2A204A] dark:text-[#C4B5FD]">
                    Author
                  </span>
                )}
                {matchedParticipant && matchedParticipant.reviewerBps >= 5000 && (
                  <span className="rounded-full bg-[#E0F2FE] px-1.5 py-0.5 text-[10px] font-semibold text-[#0369A1] dark:bg-[#102A3A] dark:text-[#7DD3FC]">
                    Reviewer
                  </span>
                )}
                {renderStancePill(c.stance)}
              </div>
              <p className="mt-1 whitespace-pre-wrap break-words text-[13px] leading-[1.45] text-[#27272A] dark:text-[#E4E4E7]">
                {c.body}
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

              {isMine &&
                (confirmDeleteId === c.id ? (
                  <span className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleDelete(c.id)}
                      className="font-semibold text-[#DC2626] hover:underline dark:text-[#F87171]"
                    >
                      Confirm delete
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(null)}
                      className="hover:underline"
                    >
                      Cancel
                    </button>
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(c.id)}
                    className="inline-flex items-center gap-0.5 hover:text-[#DC2626] dark:hover:text-[#F87171]"
                    title="Delete your comment"
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete
                  </button>
                ))}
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

        {error && (
          <div className="mb-3 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-3 py-2 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
            {error}
          </div>
        )}

        {/* Composer */}
        {walletSession ? (
          <div className="mb-4 rounded-xl border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#23272F] dark:bg-[#12141A]">
            <div className="flex items-start gap-2.5">
              <div
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-gradient-to-br text-[11px] font-semibold text-white ${avatarGradientFor(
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
                      className="fs-input h-7 w-40 py-0 text-[11.5px]"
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
                        : "Add a comment to this proposal… (stored off-chain, open to everyone)"
                  }
                  className="fs-input w-full resize-y py-2 text-[13px] leading-relaxed"
                />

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
                    {posting ? "Posting…" : "Post"}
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
    </div>
  );
};
