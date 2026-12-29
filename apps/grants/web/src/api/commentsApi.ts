import { honeypotWallet, type HoneypotSession } from "../wallet/honeypot";

export type CommentStance = "comment" | "approve" | "reject";

export interface ProposalSentiment {
  up: number;
  down: number;
  score: number;
  my_reaction: -1 | 0 | 1;
}

export interface ProposalComment {
  id: string;
  chain_id: number;
  proposal_id: number;
  parent_id: string | null;
  author_id: string;
  author_handle: string;
  stance: CommentStance;
  body: string;
  created_at_ms: number;
  like_count: number;
  liked_by_me: boolean;
  is_mine: boolean;
}

export interface ProposalDiscussionResponse {
  chain_id: number;
  proposal_id: number;
  sentiment: ProposalSentiment;
  hidden_reported_count: number;
  comments: ProposalComment[];
}

export interface ProposalDiscussionSummary {
  comment_count: number;
  up: number;
  down: number;
  score: number;
  my_reaction: -1 | 0 | 1;
}

const TOKEN_STORAGE_PREFIX = "fortitude_grants:discussion_token:v1:";
const ANON_REPORTER_ID_KEY = "fortitude_grants:anon_reporter_id:v1";

/**
 * Generates and persists a random anonymous browser reporter ID (`rep_<24 hex>`) so even
 * signed-out visitors who file a report have the reported user's comments temporarily hidden
 * strictly for them until a moderator actions the report.
 */
export function getOrCreateReporterId(): string {
  try {
    const existing = localStorage.getItem(ANON_REPORTER_ID_KEY);
    if (existing && /^rep_[0-9a-f]{24}$/i.test(existing)) {
      return existing;
    }
    const buf = new Uint8Array(12);
    crypto.getRandomValues(buf);
    const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
    const next = `rep_${hex}`;
    localStorage.setItem(ANON_REPORTER_ID_KEY, next);
    return next;
  } catch {
    return "";
  }
}

function reporterHeaders(token: string | null): Record<string, string> {
  const hdrs: Record<string, string> = {};
  if (token) hdrs.authorization = `Bearer ${token}`;
  const rid = getOrCreateReporterId();
  if (rid) hdrs["x-reporter-id"] = rid;
  return hdrs;
}

export function getSavedDiscussionToken(address: string | undefined | null): string | null {
  if (!address) return null;
  try {
    const raw = localStorage.getItem(`${TOKEN_STORAGE_PREFIX}${address.toLowerCase()}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { token?: string; expires_at_ms?: number };
    if (!parsed.token || (parsed.expires_at_ms && Date.now() > parsed.expires_at_ms)) {
      localStorage.removeItem(`${TOKEN_STORAGE_PREFIX}${address.toLowerCase()}`);
      return null;
    }
    return parsed.token;
  } catch {
    return null;
  }
}

export function saveDiscussionToken(address: string, token: string, expiresAtMs: number): void {
  try {
    localStorage.setItem(
      `${TOKEN_STORAGE_PREFIX}${address.toLowerCase()}`,
      JSON.stringify({ token, expires_at_ms: expiresAtMs })
    );
  } catch {}
}

export function clearDiscussionToken(address: string | undefined | null): void {
  if (!address) return;
  try {
    localStorage.removeItem(`${TOKEN_STORAGE_PREFIX}${address.toLowerCase()}`);
  } catch {}
}

function authHeaders(token: string | null): Record<string, string> {
  return token ? { authorization: `Bearer ${token}` } : {};
}

/**
 * Ensures the connected Honeypot wallet has an active off-chain discussion session token
 * (0 gas, 0 reputation required). Uses ML-DSA-65 `fort_signMessage` once per 30 days.
 */
export async function ensureDiscussionSession(
  walletSession: HoneypotSession,
  chainId: number
): Promise<string> {
  const existing = getSavedDiscussionToken(walletSession.fortAddress);
  if (existing) return existing;

  if (!walletSession.publicKeyHex) {
    throw new Error(
      "Reconnect your Honeypot wallet once so Grants can verify your ML-DSA-65 public key for off-chain comments and reactions."
    );
  }

  const chalRes = await fetch("/api/comments/auth/challenge", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  });
  const chalData = await chalRes.json().catch(() => ({}));
  if (!chalRes.ok || !chalData.nonce || !chalData.message) {
    throw new Error(chalData.error || "Failed to start discussion sign-in");
  }

  const signatureHex = await honeypotWallet.signMessage(chainId, String(chalData.message));

  const verRes = await fetch("/api/comments/auth/verify", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      nonce: chalData.nonce,
      public_key_hex: walletSession.publicKeyHex,
      signature_hex: signatureHex,
    }),
  });
  const verData = await verRes.json().catch(() => ({}));
  if (!verRes.ok || !verData.token) {
    throw new Error(verData.error || "Failed to verify wallet signature");
  }
  saveDiscussionToken(
    walletSession.fortAddress,
    String(verData.token),
    Number(verData.expires_at_ms || Date.now() + 30 * 86_400_000)
  );
  return String(verData.token);
}

export async function fetchProposalDiscussion(
  chainId: number,
  proposalId: number,
  token: string | null
): Promise<ProposalDiscussionResponse> {
  const res = await fetch(
    `/api/comments?chain=${encodeURIComponent(chainId)}&proposal_id=${encodeURIComponent(proposalId)}`,
    {
      cache: "no-store",
      headers: reporterHeaders(token),
    }
  );
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Failed to load comments (HTTP ${res.status})`);
  return {
    chain_id: Number(data.chain_id ?? chainId),
    proposal_id: Number(data.proposal_id ?? proposalId),
    sentiment: {
      up: Number(data.sentiment?.up ?? 0),
      down: Number(data.sentiment?.down ?? 0),
      score: Number(data.sentiment?.score ?? 0),
      my_reaction: (Number(data.sentiment?.my_reaction ?? 0) as -1 | 0 | 1) || 0,
    },
    hidden_reported_count: Number(data.hidden_reported_count ?? 0),
    comments: Array.isArray(data.comments) ? (data.comments as ProposalComment[]) : [],
  };
}

export async function fetchProposalsDiscussionSummary(
  chainId: number,
  proposalIds: number[],
  token: string | null
): Promise<Record<number, ProposalDiscussionSummary>> {
  if (proposalIds.length === 0) return {};
  const idsCsv = proposalIds.slice(0, 40).join(",");
  const res = await fetch(
    `/api/comments/summary?chain=${encodeURIComponent(chainId)}&ids=${encodeURIComponent(idsCsv)}`,
    {
      cache: "no-store",
      headers: reporterHeaders(token),
    }
  );
  if (!res.ok) return {};
  const data = await res.json().catch(() => ({}));
  const rawMap = (data?.proposals && typeof data.proposals === "object" ? data.proposals : {}) as Record<
    string,
    ProposalDiscussionSummary
  >;
  const out: Record<number, ProposalDiscussionSummary> = {};
  for (const [k, v] of Object.entries(rawMap)) {
    const pid = Number(k);
    if (Number.isFinite(pid) && pid > 0 && v) {
      out[pid] = {
        comment_count: Number(v.comment_count ?? 0),
        up: Number(v.up ?? 0),
        down: Number(v.down ?? 0),
        score: Number(v.score ?? 0),
        my_reaction: (Number(v.my_reaction ?? 0) as -1 | 0 | 1) || 0,
      };
    }
  }
  return out;
}

export async function postProposalComment(args: {
  token: string;
  chainId: number;
  proposalId: number;
  body: string;
  stance: CommentStance;
  authorHandle?: string;
  parentId?: string | null;
}): Promise<ProposalComment> {
  const res = await fetch("/api/comments", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...authHeaders(args.token),
    },
    body: JSON.stringify({
      chain_id: args.chainId,
      proposal_id: args.proposalId,
      body: args.body,
      stance: args.stance,
      author_handle: args.authorHandle || "",
      parent_id: args.parentId || null,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to post comment (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return data as ProposalComment;
}

export async function deleteProposalComment(args: {
  token: string;
  chainId: number;
  proposalId: number;
  commentId: string;
}): Promise<void> {
  const res = await fetch("/api/comments/delete", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...authHeaders(args.token),
    },
    body: JSON.stringify({
      chain_id: args.chainId,
      proposal_id: args.proposalId,
      comment_id: args.commentId,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to delete comment (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
}

export async function toggleCommentLike(args: {
  token: string;
  chainId: number;
  proposalId: number;
  commentId: string;
}): Promise<{ comment_id: string; liked: boolean; like_count: number }> {
  const res = await fetch("/api/comments/like", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...authHeaders(args.token),
    },
    body: JSON.stringify({
      chain_id: args.chainId,
      proposal_id: args.proposalId,
      comment_id: args.commentId,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to toggle like (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return {
    comment_id: String(data.comment_id ?? args.commentId),
    liked: Boolean(data.liked),
    like_count: Number(data.like_count ?? 0),
  };
}

export async function reactToProposal(args: {
  token: string;
  chainId: number;
  proposalId: number;
  reaction: -1 | 0 | 1;
}): Promise<ProposalSentiment> {
  const res = await fetch("/api/proposals/react", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...authHeaders(args.token),
    },
    body: JSON.stringify({
      chain_id: args.chainId,
      proposal_id: args.proposalId,
      reaction: args.reaction,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to save reaction (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return {
    up: Number(data.up ?? 0),
    down: Number(data.down ?? 0),
    score: Number(data.score ?? 0),
    my_reaction: (Number(data.my_reaction ?? 0) as -1 | 0 | 1) || 0,
  };
}

export interface DiscussionAuthMe {
  authenticated: boolean;
  author_id: string | null;
  default_handle: string | null;
  is_bootstrap_authority: boolean;
  is_moderator: boolean;
}

export interface BlockedUserRecord {
  chain_id: number;
  author_id: string;
  reason: string;
  blocked_at_ms: number;
  purged_comments: number;
  purged_comment_likes: number;
  purged_proposal_reactions: number;
}

export interface ModeratorRecord {
  chain_id: number;
  author_id: string;
  note: string;
  granted_at_ms: number;
}

export async function fetchDiscussionMe(token: string | null): Promise<DiscussionAuthMe> {
  if (!token) {
    return {
      authenticated: false,
      author_id: null,
      default_handle: null,
      is_bootstrap_authority: false,
      is_moderator: false,
    };
  }
  const res = await fetch("/api/comments/auth/me", {
    cache: "no-store",
    headers: authHeaders(token),
  });
  const data = await res.json().catch(() => ({}));
  return {
    authenticated: Boolean(data.authenticated),
    author_id: typeof data.author_id === "string" ? data.author_id : null,
    default_handle: typeof data.default_handle === "string" ? data.default_handle : null,
    is_bootstrap_authority: Boolean(data.is_bootstrap_authority),
    is_moderator: Boolean(data.is_moderator),
  };
}

export async function modBlockUser(args: {
  token: string;
  chainId: number;
  authorId: string;
  reason?: string;
  purgeExisting?: boolean;
}): Promise<{
  author_id: string;
  purged: { comments: number; comment_likes: number; proposal_reactions: number };
}> {
  const res = await fetch("/api/comments/mod/block", {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders(args.token) },
    body: JSON.stringify({
      chain_id: args.chainId,
      author_id: args.authorId,
      reason: args.reason || "",
      purge_existing: args.purgeExisting !== false,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to block user (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return data;
}

export async function modUnblockUser(args: {
  token: string;
  chainId: number;
  authorId: string;
}): Promise<void> {
  const res = await fetch("/api/comments/mod/unblock", {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders(args.token) },
    body: JSON.stringify({ chain_id: args.chainId, author_id: args.authorId }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to unblock user (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
}

export async function modListBlocked(
  chainId: number,
  token: string
): Promise<BlockedUserRecord[]> {
  const res = await fetch(`/api/comments/mod/blocked?chain=${encodeURIComponent(chainId)}`, {
    cache: "no-store",
    headers: authHeaders(token),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to load blocked users (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return Array.isArray(data.blocked_users) ? (data.blocked_users as BlockedUserRecord[]) : [];
}

export async function modGrantModerator(args: {
  token: string;
  chainId: number;
  authorId: string;
  note?: string;
}): Promise<void> {
  const res = await fetch("/api/comments/mod/grant", {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders(args.token) },
    body: JSON.stringify({
      chain_id: args.chainId,
      author_id: args.authorId,
      note: args.note || "",
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to grant moderator (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
}

export async function modRevokeModerator(args: {
  token: string;
  chainId: number;
  authorId: string;
}): Promise<void> {
  const res = await fetch("/api/comments/mod/revoke", {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders(args.token) },
    body: JSON.stringify({ chain_id: args.chainId, author_id: args.authorId }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to revoke moderator (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
}

export async function modListModerators(
  chainId: number,
  token: string
): Promise<ModeratorRecord[]> {
  const res = await fetch(`/api/comments/mod/moderators?chain=${encodeURIComponent(chainId)}`, {
    cache: "no-store",
    headers: authHeaders(token),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to load moderators (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return Array.isArray(data.moderators) ? (data.moderators as ModeratorRecord[]) : [];
}

export type ReportCategory = "phishing" | "spam" | "offensive" | "scam" | "other";

export interface ContentReportRecord {
  id: string;
  chain_id: number;
  target_type: "comment" | "proposal";
  proposal_id: number;
  comment_id: string | null;
  target_author_id: string | null;
  target_excerpt: string;
  category: ReportCategory;
  details: string;
  reporter_id: string;
  status: "open" | "dismissed" | "actioned";
  created_at_ms: number;
}

export async function submitContentReport(args: {
  chainId: number;
  proposalId: number;
  commentId?: string | null;
  category: ReportCategory;
  details?: string;
  token?: string | null;
}): Promise<{
  ok: boolean;
  duplicate?: boolean;
  message?: string;
  report_id?: string;
  muted_author_id?: string | null;
}> {
  const res = await fetch("/api/comments/report", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...reporterHeaders(args.token ?? null),
    },
    body: JSON.stringify({
      chain_id: args.chainId,
      proposal_id: args.proposalId,
      comment_id: args.commentId || null,
      category: args.category,
      details: args.details || "",
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Failed to submit report (HTTP ${res.status})`);
  }
  return data;
}

export async function modListReports(
  chainId: number,
  token: string,
  status: "open" | "all" = "open"
): Promise<ContentReportRecord[]> {
  const res = await fetch(
    `/api/comments/mod/reports?chain=${encodeURIComponent(chainId)}&status=${encodeURIComponent(status)}`,
    {
      cache: "no-store",
      headers: authHeaders(token),
    }
  );
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to load reports (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return Array.isArray(data.reports) ? (data.reports as ContentReportRecord[]) : [];
}

export async function modResolveReport(args: {
  token: string;
  chainId: number;
  reportId: string;
  action: "dismiss" | "delete_comment" | "block_and_purge" | "actioned";
  reason?: string;
}): Promise<any> {
  const res = await fetch("/api/comments/mod/reports/resolve", {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders(args.token) },
    body: JSON.stringify({
      chain_id: args.chainId,
      report_id: args.reportId,
      action: args.action,
      reason: args.reason || "",
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to resolve report (HTTP ${res.status})`);
    (err as any).status = res.status;
    throw err;
  }
  return data;
}
