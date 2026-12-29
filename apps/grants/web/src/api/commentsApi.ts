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
  author_address: string;
  author_handle: string;
  stance: CommentStance;
  body: string;
  created_at_ms: number;
  like_count: number;
  liked_by_me: boolean;
}

export interface ProposalDiscussionResponse {
  chain_id: number;
  proposal_id: number;
  sentiment: ProposalSentiment;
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
    body: JSON.stringify({ address: walletSession.fortAddress }),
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
      address: walletSession.fortAddress,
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
      headers: authHeaders(token),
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
      headers: authHeaders(token),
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
