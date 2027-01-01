import React, { useEffect, useState } from "react";
import { Check, CheckCircle2, Copy, ExternalLink, RefreshCw, Unplug, Wallet } from "lucide-react";
import { MAINNET_BOUNTY_PROXY, MAINNET_CHAIN_ID } from "../crypto/tag40";
import { honeypotWallet, type HoneypotSession } from "../wallet/honeypot";

interface HoneypotConnectCardProps {
  compact?: boolean;
  onTag40Ready?: (tag40: string) => void;
}

export const HoneypotConnectCard: React.FC<HoneypotConnectCardProps> = ({
  compact = false,
  onTag40Ready,
}) => {
  const [session, setSession] = useState<HoneypotSession | null>(() => honeypotWallet.session);
  const [connecting, setConnecting] = useState(false);
  const [fetchingTag, setFetchingTag] = useState(false);
  const [pendingUri, setPendingUri] = useState<string | null>(null);
  const [pendingUrl, setPendingUrl] = useState<string | null>(null);
  const [copiedUri, setCopiedUri] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const unsub = honeypotWallet.subscribe((next) => {
      setSession(next);
      if (next?.bountyTag40 && onTag40Ready) {
        onTag40Ready(next.bountyTag40);
      }
    });
    if (honeypotWallet.session?.bountyTag40 && onTag40Ready) {
      onTag40Ready(honeypotWallet.session.bountyTag40);
    }
    return unsub;
  }, [onTag40Ready]);

  const handleConnect = async () => {
    setConnecting(true);
    setError(null);
    setPendingUri(null);
    setPendingUrl(null);
    try {
      const res = await honeypotWallet.connectAndGetBountyTag40((uri, url) => {
        setPendingUri(uri);
        setPendingUrl(url);
      });
      setSession(res.session);
      setPendingUri(null);
      setPendingUrl(null);
      onTag40Ready?.(res.tag40);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Could not connect Honeypot wallet");
    } finally {
      setConnecting(false);
    }
  };

  const handleRefreshTag = async () => {
    setFetchingTag(true);
    setError(null);
    try {
      const res = await honeypotWallet.getTag40(
        MAINNET_CHAIN_ID,
        MAINNET_BOUNTY_PROXY,
        "Fortitude Bug Bounty Payout"
      );
      onTag40Ready?.(res.tag40);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to fetch ft1... payout tag");
    } finally {
      setFetchingTag(false);
    }
  };

  const handleCopyUri = () => {
    if (!pendingUri) return;
    void navigator.clipboard?.writeText(pendingUri);
    setCopiedUri(true);
    setTimeout(() => setCopiedUri(false), 1500);
  };

  const tag40 = session?.bountyTag40;

  return (
    <div
      className={`ph-no-capture rounded-xl border border-[#E5E5E0] bg-[#FAFAF8] dark:border-[#262932] dark:bg-[#101216] ${
        compact ? "p-3.5" : "p-4"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2">
          <Wallet className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
          <div>
            <div className="text-[13px] font-semibold text-[#111113] dark:text-white">
              Honeypot wallet (Mainnet payout tag)
            </div>
            {!tag40 && (
              <p className="text-[12px] text-[#52525B] dark:text-[#9CA3AF]">
                Connect Honeypot to get your verified Mainnet ft1... bounty payout address.
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {session ? (
            <>
              <button
                type="button"
                disabled={fetchingTag}
                onClick={() => void handleRefreshTag()}
                className="fs-btn-secondary h-[32px] px-2.5 text-[12px]"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${fetchingTag ? "animate-spin" : ""}`} />
                {tag40 ? "Refresh tag" : "Get ft1... tag"}
              </button>
              <button
                type="button"
                onClick={() => {
                  honeypotWallet.disconnect();
                  setError(null);
                }}
                className="fs-btn-secondary h-[32px] px-2.5 text-[12px]"
              >
                <Unplug className="h-3.5 w-3.5" />
                Disconnect
              </button>
            </>
          ) : (
            <button
              type="button"
              disabled={connecting}
              onClick={() => void handleConnect()}
              className="fs-btn-primary h-[34px] px-3.5 text-[12.5px]"
            >
              <Wallet className="h-3.5 w-3.5" />
              {connecting ? "Waiting for Honeypot..." : "Connect Honeypot wallet"}
            </button>
          )}
        </div>
      </div>

      {tag40 && (
        <div className="ph-no-capture mt-2.5 rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] px-3 py-2 text-[12px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          <div className="flex items-center gap-1.5 font-medium">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            Verified Mainnet payout tag (Chain 4134)
          </div>
          <div className="ph-no-capture mt-1 break-all font-mono text-[11px]">{tag40}</div>
        </div>
      )}

      {connecting && pendingUrl && pendingUri && (
        <div className="ph-no-capture mt-3 space-y-2 rounded-lg border border-[#E5E5E0] bg-white p-3 text-[12px] dark:border-[#262932] dark:bg-[#15171C]">
          <p className="text-[#52525B] dark:text-[#A1A1AA]">
            Approve the connection in Honeypot. If the tab did not open, use the link below or paste
            the pairing URI into Honeypot.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <a
              href={pendingUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
            >
              Open Honeypot <ExternalLink className="h-3 w-3" />
            </a>
            <button
              type="button"
              onClick={handleCopyUri}
              className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
            >
              {copiedUri ? (
                <>
                  <Check className="h-3 w-3 text-[#157347]" /> Copied URI
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" /> Copy pairing URI
                </>
              )}
            </button>
          </div>
          <div className="break-all font-mono text-[10.5px] text-[#71717A]">{pendingUri}</div>
        </div>
      )}

      {error && (
        <div className="mt-2.5 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}
    </div>
  );
};
