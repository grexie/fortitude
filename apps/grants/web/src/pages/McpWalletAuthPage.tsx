import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Lock,
  ShieldCheck,
  Wallet,
  XCircle,
} from "lucide-react";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import type { ParticipantRecord } from "../api/types";
import { honeypotWallet, type HoneypotSession } from "../wallet/honeypot";

interface McpWalletAuthPageProps {
  chainId: number;
  walletSession: HoneypotSession | null;
  myParticipant: ParticipantRecord | null;
  onConnectWallet: () => void;
}

interface McpAuthMetadata {
  auth_id: string;
  agent_name: string;
  requested_scopes?: string[];
  status: string;
  expires_at_ms: number;
}

export const McpWalletAuthPage: React.FC<McpWalletAuthPageProps> = ({
  chainId,
  walletSession,
  myParticipant,
  onConnectWallet,
}) => {
  const [searchParams] = useSearchParams();
  const authId = (searchParams.get("id") || "").trim();

  const [meta, setMeta] = useState<McpAuthMetadata | null>(null);
  const [loading, setLoading] = useState(true);
  const [handle, setHandle] = useState("");
  const [grantModerationOptIn, setGrantModerationOptIn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [approvedInfo, setApprovedInfo] = useState<{
    author_id: string;
    default_handle: string;
  } | null>(null);

  useEffect(() => {
    if (myParticipant?.handle && !handle) {
      setHandle(myParticipant.handle);
    }
  }, [myParticipant?.handle]);

  useEffect(() => {
    let active = true;
    if (!authId || !/^gma_[0-9a-fA-F]{12,44}$/.test(authId)) {
      setError("Invalid or missing authorization ID (?id=gma_...).");
      setLoading(false);
      return;
    }
    (async () => {
      try {
        const res = await fetch(`/api/comments/auth/mcp?id=${encodeURIComponent(authId)}`, {
          cache: "no-store",
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.error || `Authorization request unavailable (HTTP ${res.status})`);
        }
        if (!active) return;
        setMeta(data as McpAuthMetadata);
      } catch (e: unknown) {
        console.error("[grants:auth] loadMcpWalletAuth failed", formatErrorDetails(e));
        if (active) setError(e instanceof Error ? e.message : "Failed to load authorization request.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [authId]);

  const handleAuthorize = async () => {
    if (!meta || !walletSession) return;
    if (!walletSession.publicKeyHex) {
      setError(
        "Reconnect your Honeypot wallet once so Grants can verify your ML-DSA-65 public key."
      );
      return;
    }
    setError(null);
    setBusy(true);
    try {
      // `[DAO-007]` Default strictly to least-privilege discussion scopes; moderation:write is ONLY
      // included if the agent requested it AND the user explicitly checked the opt-in confirmation.
      const approvedScopes = ["comments:write", "reactions:write"];
      if (grantModerationOptIn && meta.requested_scopes?.includes("moderation:write")) {
        approvedScopes.push("moderation:write");
      }
      const chalRes = await fetch("/api/comments/auth/challenge", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          flow: "mcp",
          auth_id: meta.auth_id,
          scopes: approvedScopes,
        }),
      });
      const chalData = await chalRes.json().catch(() => ({}));
      if (!chalRes.ok || !chalData.nonce || !chalData.message) {
        throw new Error(chalData.error || "Failed to generate sign-in challenge.");
      }

      const signatureHex = await honeypotWallet.signMessage(chainId, String(chalData.message));

      const appRes = await fetch("/api/comments/auth/mcp-approve", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          auth_id: meta.auth_id,
          nonce: chalData.nonce,
          public_key_hex: walletSession.publicKeyHex,
          signature_hex: signatureHex,
          default_handle: handle.trim(),
        }),
      });
      const appData = await appRes.json().catch(() => ({}));
      if (!appRes.ok) {
        throw new Error(appData.error || `Authorization failed (HTTP ${appRes.status})`);
      }
      setApprovedInfo({
        author_id: String(appData.author_id || ""),
        default_handle: String(appData.default_handle || ""),
      });
    } catch (e: unknown) {
      console.error("[grants:auth] approveMcpWalletAuth failed", formatErrorDetails(e));
      setError(e instanceof Error ? e.message : "Wallet authorization failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-lg py-6">
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <div className="flex items-center gap-2 text-[14px] font-semibold text-[#111113] dark:text-white">
            <Bot className="h-4 w-4 text-[#6D28D9] dark:text-[#A78BFA]" />
            <span>Authorize Agent for Grants Discussion</span>
          </div>
          <span className="fs-pill-purple">0 Gas · Pseudonymous</span>
        </div>

        <div className="space-y-4 p-5">
          {error && (
            <div
              data-pii="true"
              className="ph-no-capture flex items-start gap-2 rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-3.5 py-2.5 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {loading ? (
            <div className="py-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
              Loading authorization request…
            </div>
          ) : !meta ? (
            <div className="space-y-3 py-6 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
              <p>This agent authorization link is invalid, expired, or has already been claimed.</p>
              <Link to="/proposals" className="fs-btn-secondary inline-flex">
                Back to Proposals
              </Link>
            </div>
          ) : approvedInfo || meta.status === "approved" ? (
            <div className="space-y-4">
              <div className="rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] p-4 text-[13px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                <div className="flex items-center gap-2 font-semibold">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span>{meta.agent_name} Authorized!</span>
                </div>
                <p className="mt-1.5 text-[12.5px] opacity-90">
                  Return to your agent — it can now poll{" "}
                  <code className="font-mono">grants_poll_wallet_auth</code> with its private{" "}
                  <code className="font-mono">poll_secret</code> (never included in this URL) to
                  pick up its 30-day pseudonymous discussion session. You can close this tab.
                </p>
                {approvedInfo?.author_id && (
                  <div data-pii="true" className="ph-no-capture mt-2 font-mono text-[11.5px]">
                    Pseudonymous ID: <strong>{approvedInfo.author_id}</strong>
                    {approvedInfo.default_handle ? ` (${approvedInfo.default_handle})` : ""}
                  </div>
                )}
              </div>
              <Link to="/proposals" className="fs-btn-primary w-full justify-center">
                View Grants Proposals
              </Link>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 text-[12.5px] dark:border-[#242934] dark:bg-[#0D0F14]">
                <div className="font-semibold text-[#111113] dark:text-white">
                  {meta.agent_name}
                </div>
                <p className="mt-1 text-[#52525B] dark:text-[#9CA3AF]">
                  is requesting permission to participate in proposal discussions and community
                  likes/dislikes on <strong>grants.fortitude.grexie.com</strong> on your behalf.
                </p>

                <ul className="mt-3 space-y-1.5 text-[12px] text-[#3F3F46] dark:text-[#D4D4D8]">
                  <li className="flex items-start gap-2">
                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#15803D] dark:text-[#6EE7B7]" />
                    <span>View, post, reply to, and delete your own comments on proposals</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#15803D] dark:text-[#6EE7B7]" />
                    <span>Like / dislike / unlike proposals and heart comments</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B91C1C] dark:text-[#FCA5A5]" />
                    <span>
                      <strong>Cannot</strong> spend FORT, submit proposals, cast on-chain DAO votes,
                      moderate discussions (unless explicitly opted in below), or access wallet keys
                    </span>
                  </li>
                  <li className="flex items-start gap-2">
                    <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#6D28D9] dark:text-[#A78BFA]" />
                    <span>
                      <strong>Zero address exposure:</strong> your <code className="font-mono">fort1…</code>{" "}
                      address is never stored or published
                    </span>
                  </li>
                </ul>
              </div>

              {meta.requested_scopes?.includes("moderation:write") && (
                <label
                  data-pii="true"
                  className="ph-no-capture flex cursor-pointer items-start gap-2.5 rounded-lg border border-[#FDE68A] bg-[#FFFBEB] p-3 text-[12px] text-[#92400E] dark:border-[#78350F] dark:bg-[#291E0B] dark:text-[#FCD34D]"
                >
                  <input
                    type="checkbox"
                    checked={grantModerationOptIn}
                    onChange={(e) => setGrantModerationOptIn(e.target.checked)}
                    disabled={busy}
                    className="mt-0.5 h-4 w-4 shrink-0"
                  />
                  <span>
                    <strong>High-Privilege Opt-In (`moderation:write`):</strong> This agent also
                    requested moderation access (blocking users, purging comments, resolving reports).
                    Leave unchecked unless you explicitly want <strong>{meta.agent_name}</strong> to
                    act with your Moderator / Bootstrap Grant Authority powers.
                  </span>
                </label>
              )}

              <div>
                <label className="fs-label mb-1 block">
                  Default Display Name (Optional, shown on comments)
                </label>
                <input
                  value={handle}
                  onChange={(e) => setHandle(e.target.value)}
                  maxLength={32}
                  disabled={busy}
                  placeholder="e.g. grexie.dev (leave blank for anonymous Member ID)"
                  data-pii="true"
                  className="ph-no-capture fs-input w-full text-[13px]"
                />
              </div>

              {!walletSession ? (
                <button
                  type="button"
                  onClick={onConnectWallet}
                  className="fs-btn-primary w-full justify-center py-2.5"
                >
                  <Wallet className="h-4 w-4" />
                  Connect Honeypot Wallet to Continue
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleAuthorize()}
                  className="fs-btn-primary w-full justify-center py-2.5"
                >
                  <ShieldCheck className="h-4 w-4" />
                  {busy ? "Waiting for Honeypot Signature…" : `Sign & Authorize ${meta.agent_name}`}
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
