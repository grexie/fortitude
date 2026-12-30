import { formatErrorDetails } from "../analytics/consoleSanitizer";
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

const LEGACY_TOKEN_STORAGE_PREFIX = "fortitude_grants:discussion_token:v1:";
const ANON_REPORTER_ID_KEY = "fortitude_grants:anon_reporter_id:v1";
const COOKIE_AUTH_SENTINEL = "cookie";

/**
 * `[DAO-015]` Scrubs any legacy plaintext `gc_...` tokens left in `localStorage` from prior builds.
 * Browser discussion sessions now live strictly in `HttpOnly; Secure; SameSite=Strict` cookies.
 */
function scrubLegacyLocalStorageTokens(): void {
  try {
    const toRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith(LEGACY_TOKEN_STORAGE_PREFIX)) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) localStorage.removeItem(k);
  } catch {}
}

scrubLegacyLocalStorageTokens();

// In-memory hint that the current browser session already has a valid HttpOnly cookie for this address.
const cookieAuthAddresses = new Set<string>();
// Deduplicate concurrent `fort_signMessage` sign-in prompts so clicking react + post never double-prompts.
const inFlightSessionAuth = new Map<string, Promise<string>>();

type SignInWaitListener = (waiting: boolean) => void;
const signInWaitListeners = new Set<SignInWaitListener>();
let activeSignInWaitCount = 0;

export function isWaitingForDiscussionSignIn(): boolean {
  return activeSignInWaitCount > 0;
}

export function subscribeDiscussionSignIn(listener: SignInWaitListener): () => void {
  signInWaitListeners.add(listener);
  listener(activeSignInWaitCount > 0);
  return () => {
    signInWaitListeners.delete(listener);
  };
}

export function cancelDiscussionSignIn(): void {
  honeypotWallet.cancelPendingSignMessage();
}

export function isSignInCancelledError(err: unknown): boolean {
  return err instanceof Error && err.name === "SignInCancelledError";
}

function setSignInWaiting(delta: 1 | -1): void {
  activeSignInWaitCount = Math.max(0, activeSignInWaitCount + delta);
  const waiting = activeSignInWaitCount > 0;
  for (const fn of signInWaitListeners) {
    try {
      fn(waiting);
    } catch {}
  }
}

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
  if (token && token !== COOKIE_AUTH_SENTINEL) hdrs.authorization = `Bearer ${token}`;
  const rid = getOrCreateReporterId();
  if (rid) hdrs["x-reporter-id"] = rid;
  return hdrs;
}

export function getSavedDiscussionToken(address: string | undefined | null): string | null {
  if (!address) return null;
  return cookieAuthAddresses.has(address.toLowerCase()) ? COOKIE_AUTH_SENTINEL : null;
}

export function markDiscussionAuthenticated(address: string | undefined | null): void {
  scrubLegacyLocalStorageTokens();
  if (address) cookieAuthAddresses.add(address.toLowerCase());
}

export function saveDiscussionToken(address: string, _token: string, _expiresAtMs: number): void {
  markDiscussionAuthenticated(address);
}

export function clearDiscussionToken(address: string | undefined | null): Promise<void> {
  scrubLegacyLocalStorageTokens();
  if (address) cookieAuthAddresses.delete(address.toLowerCase());
  return fetch("/api/comments/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  })
    .then(() => undefined)
    .catch((e: unknown) => {
      console.error("[grants:comments] logout failed", formatErrorDetails(e));
      return undefined;
    });
}

function authHeaders(token: string | null): Record<string, string> {
  return token && token !== COOKIE_AUTH_SENTINEL ? { authorization: `Bearer ${token}` } : {};
}

/**
 * Ensures the connected Honeypot wallet has an active HttpOnly cookie discussion session
 * (0 gas, 0 reputation required). Uses ML-DSA-65 `fort_signMessage` once per 30 days.
 */
export async function ensureDiscussionSession(
  walletSession: HoneypotSession,
  chainId: number
): Promise<string> {
  const addrKey = walletSession.fortAddress.toLowerCase();
  if (cookieAuthAddresses.has(addrKey)) return COOKIE_AUTH_SENTINEL;

  const flightKey = `${chainId}:${addrKey}`;
  const existingFlight = inFlightSessionAuth.get(flightKey);
  if (existingFlight) return existingFlight;

  const task = (async (): Promise<string> => {
    // Check whether an existing HttpOnly cookie session is already active on this browser.
    try {
      const me = await fetchDiscussionMe(COOKIE_AUTH_SENTINEL);
      if (me.authenticated) {
        cookieAuthAddresses.add(addrKey);
        return COOKIE_AUTH_SENTINEL;
      }
    } catch {}

    const initialSession = honeypotWallet.session ?? walletSession;
    if (!initialSession.publicKeyHex) {
      throw new Error(
        "Reconnect your Honeypot wallet once so Grants can verify your ML-DSA-65 public key for off-chain comments and reactions."
      );
    }

    const chalRes = await fetch("/api/comments/auth/challenge", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ flow: "web" }),
    });
    const chalData = await chalRes.json().catch(() => ({}));
    if (!chalRes.ok || !chalData.nonce || !chalData.message) {
      const reason = chalData.error || "Failed to start discussion sign-in";
      console.error("[grants:comments] authChallenge failed", { status: chalRes.status, reason });
      throw new Error(reason);
    }

    setSignInWaiting(1);
    let signatureHex: string;
    try {
      signatureHex = await honeypotWallet.signMessage(chainId, String(chalData.message));
    } finally {
      setSignInWaiting(-1);
    }

    // Re-read the active session after signing in case the user reconnected Honeypot (possibly
    // switching accounts) while the sign-in prompt was pending.
    const activeSession = honeypotWallet.session ?? walletSession;
    if (!activeSession.publicKeyHex) {
      throw new Error(
        "Reconnect your Honeypot wallet once so Grants can verify your ML-DSA-65 public key for off-chain comments and reactions."
      );
    }

    const verRes = await fetch("/api/comments/auth/verify", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        nonce: chalData.nonce,
        public_key_hex: activeSession.publicKeyHex,
        signature_hex: signatureHex,
      }),
    });
    const verData = await verRes.json().catch(() => ({}));
    if (!verRes.ok || !verData.author_id) {
      const reason = verData.error || "Failed to verify wallet signature";
      console.error("[grants:comments] authVerify failed", { status: verRes.status, reason });
      throw new Error(reason);
    }
    cookieAuthAddresses.add(activeSession.fortAddress.toLowerCase());
    return COOKIE_AUTH_SENTINEL;
  })();

  inFlightSessionAuth.set(flightKey, task);
  try {
    return await task;
  } finally {
    inFlightSessionAuth.delete(flightKey);
  }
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
      credentials: "same-origin",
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
      credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
  const res = await fetch("/api/comments/auth/me", {
    cache: "no-store",
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
    credentials: "same-origin",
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
      credentials: "same-origin",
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
    credentials: "same-origin",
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
