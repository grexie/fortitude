import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  ExternalLink,
  FilePlus2,
  Fuel,
  RefreshCcw,
  ShieldCheck,
} from "lucide-react";
import { NETWORKS, type DaoStateSnapshot, type L1SponsorStatus } from "../api/types";
import {
  computeL1SponsorTelemetry,
  formatFort,
  formatFortMetric,
  formatFortRemaining,
  shortHex,
} from "../codec/fip4";
import {
  encodeBridgePool4ToL1Calldata,
  encodeReclaimSponsorshipCalldata,
} from "../api/daoClient";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import { CopyButton } from "../components/StatusPill";
import type { HoneypotSession } from "../wallet/honeypot";

interface SponsoredPageProps {
  snapshot: DaoStateSnapshot;
  l1SponsorStatus?: L1SponsorStatus | null;
  walletSession: HoneypotSession | null;
  onExecuteTx: (label: string, dataHex: string) => Promise<string | null>;
}

export const SponsoredPage: React.FC<SponsoredPageProps> = ({
  snapshot,
  l1SponsorStatus,
  walletSession,
  onExecuteTx,
}) => {
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [bridgeTarget, setBridgeTarget] = useState<string | null>(null);
  const [sponsorPubkeyHex, setSponsorPubkeyHex] = useState(
    () => l1SponsorStatus?.sponsor_pubkey_hex ?? ""
  );
  const [sponsorPopSigHex, setSponsorPopSigHex] = useState(
    () => l1SponsorStatus?.sponsor_pop_sig_hex ?? ""
  );

  const effectiveSponsorPubkeyHex = (
    sponsorPubkeyHex.trim() ||
    l1SponsorStatus?.sponsor_pubkey_hex ||
    ""
  ).trim();
  const effectiveSponsorPopSigHex = (
    sponsorPopSigHex.trim() ||
    l1SponsorStatus?.sponsor_pop_sig_hex ||
    ""
  ).trim();

  const pool4 = snapshot.pools[4];
  const net = NETWORKS[snapshot.chainId];

  // Aggregate live per-contract L1 FIP-103 spend across bridged grants (kept distinct from DAO settled custody `[DAO-001]`).
  const liveBridgedL1Spent = snapshot.sponsoredContracts.reduce((sum, sc) => {
    const l1 = computeL1SponsorTelemetry(
      sc.approvedAllocation,
      l1SponsorStatus,
      sc.targetContract,
      snapshot.chainId
    );
    return l1 ? sum + l1.l1Spent : sum;
  }, 0n);

  const handleBridge = async (target: string) => {
    const sid = l1SponsorStatus?.sponsor_id;
    if (!sid) {
      setErr("L1 paymaster sponsor_id is not configured on this server.");
      return;
    }
    if (!effectiveSponsorPubkeyHex || !effectiveSponsorPopSigHex) {
      setBridgeTarget(target);
      setErr(
        "Hardened v0.9.3+ bridgePool4ToL1 requires the paymaster's 1,952-byte ML-DSA-65 public key (sponsorPubkeyHex) and 3,309-byte Proof-of-Possession signature (sponsorPopSigHex)."
      );
      return;
    }
    setBusy(`bridge:${target}`);
    setMsg(null);
    setErr(null);
    try {
      const hash = await onExecuteTx(
        "Bridge Pool 4 Allocation to L1 Paymaster",
        encodeBridgePool4ToL1Calldata(
          target,
          sid,
          effectiveSponsorPubkeyHex,
          effectiveSponsorPopSigHex
        )
      );
      if (hash) {
        setBridgeTarget(null);
        setMsg(`Bridged Pool 4 allocation to L1 FIP-103 paymaster! Tx: ${hash}`);
      }
    } catch (e: unknown) {
      console.error("[grants:sponsored] bridgePool4ToL1 failed", formatErrorDetails(e));
      setErr(e instanceof Error ? e.message : "Bridge to L1 failed");
    } finally {
      setBusy(null);
    }
  };

  const handleReclaim = async (target: string) => {
    setBusy(target);
    setMsg(null);
    setErr(null);
    try {
      const hash = await onExecuteTx(
        "Reclaim Expired Sponsorship",
        encodeReclaimSponsorshipCalldata(target)
      );
      if (hash) setMsg(`Reclaimed expired sponsorship allowance! Tx: ${hash}`);
    } catch (e: unknown) {
      console.error("[grants:sponsored] reclaimExpiredSponsorship failed", formatErrorDetails(e));
      setErr(e instanceof Error ? e.message : "Reclaim failed");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div className="max-w-2xl">
          <div className="mb-2 flex flex-col items-start gap-1.5">
            <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[#111113] dark:text-white">
              DAO-Approved Smart Contract Sponsorship Registry
            </h1>
            <span className="fs-pill-shielded shrink-0 whitespace-nowrap">
              <Fuel className="h-3 w-3 shrink-0" /> Pool 4, 2% (2M FORT, 20y)
            </span>
          </div>
          <p className="text-[12.5px] leading-relaxed text-[#71717A] dark:text-[#8B949E]">
            Sponsored transaction grants are allocated strictly from the{" "}
            <strong className="text-[#111113] dark:text-[#EAECEF]">already-vested</strong> balance of
            Pool 4. Wallets (including Honeypot) may sponsor zero-FORT calls targeting approved
            contracts up to per-tx, per-epoch, and grant caps (
            <code className="font-mono">FIP-103</code> + <code className="font-mono">FIP-116</code>{" "}
            §5.2).
          </p>
        </div>
        <Link to="/apply?pool=4" className="fs-btn-emerald">
          <FilePlus2 className="h-3.5 w-3.5" />
          Apply for Sponsorship Grant
        </Link>
      </div>

      {/* Pool 4 Summary Strip (Fortscan 3-column card) */}
      <div className="fs-card overflow-hidden">
        <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] sm:grid-cols-3 sm:divide-x sm:divide-y-0 dark:divide-[#20242C]">
          <div className="p-4">
            <div className="fs-label">Already-Vested Available</div>
            <div className="mt-1 font-mono text-[18px] font-semibold tabular-nums text-[#198754] dark:text-[#56D39A]">
              {formatFort(pool4.available, 2)} FORT
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
              200K genesis, 90K/yr (7,500/mo) · auto-claimed on proposal processing
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Active Registry Allocations</div>
            <div className="mt-1 font-mono text-[18px] font-semibold tabular-nums text-[#111113] dark:text-white">
              {formatFort(pool4.allocated, 2)} FORT
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
              Non-extractable, Reclaimable upon expiry
            </div>
          </div>
          <div className="p-4">
            <div className="fs-label">Sponsored Gas Burned</div>
            <div
              className="mt-1 font-mono text-[18px] font-semibold tabular-nums text-[#111113] dark:text-white"
              title={`Active L1 contract budgets burned: ${formatFort(liveBridgedL1Spent, 18)} FORT · Settled in DAO contract: ${formatFort(pool4.claimed, 18)} FORT`}
            >
              {formatFortMetric(pool4.claimed + liveBridgedL1Spent)}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
              {liveBridgedL1Spent > 0n
                ? `${formatFortMetric(liveBridgedL1Spent)} live on L1 · ${formatFortMetric(pool4.claimed)} settled on expiry`
                : "Burned by contract-scoped FIP-103 budgets"}
            </div>
          </div>
        </div>
      </div>

      {msg && (
        <div className="rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-4 py-2.5 text-[12.5px] font-medium text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#7CE0B0]">
          {msg}
        </div>
      )}
      {err && (
        <div className="rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-4 py-2.5 text-[12.5px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {err}
        </div>
      )}

      {bridgeTarget && l1SponsorStatus?.sponsor_id && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleBridge(bridgeTarget);
          }}
          data-pii="true"
          className="ph-no-capture fs-card space-y-3 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
              ML-DSA-65 Sponsor Proof-of-Possession for <code className="font-mono">{shortHex(bridgeTarget, 12, 8)}</code>
            </h3>
            <button
              type="button"
              onClick={() => setBridgeTarget(null)}
              className="fs-btn-secondary py-1 text-[11px]"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="fs-label mb-1 block">
                Sponsor ML-DSA-65 Public Key (1,952 bytes hex)
              </label>
              <textarea
                rows={2}
                value={sponsorPubkeyHex || l1SponsorStatus.sponsor_pubkey_hex || ""}
                onChange={(e) => setSponsorPubkeyHex(e.target.value)}
                placeholder="0x... (3,904 hex chars deriving canonical sponsor_id)"
                data-pii="true"
                className="ph-no-capture fs-input font-mono text-[11px]"
                required
              />
            </div>
            <div>
              <label className="fs-label mb-1 block">
                Sponsor ML-DSA-65 PoP Signature (3,309 bytes hex)
              </label>
              <textarea
                rows={2}
                value={sponsorPopSigHex || l1SponsorStatus.sponsor_pop_sig_hex || ""}
                onChange={(e) => setSponsorPopSigHex(e.target.value)}
                placeholder="0x... (6,618 hex chars over fort:fip103:sponsor-admin:pop:v1:)"
                data-pii="true"
                className="ph-no-capture fs-input font-mono text-[11px]"
                required
              />
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={
                !walletSession ||
                !effectiveSponsorPubkeyHex ||
                !effectiveSponsorPopSigHex ||
                busy === `bridge:${bridgeTarget}`
              }
              className="fs-btn-emerald"
            >
              <Fuel className="h-3.5 w-3.5" />
              {busy === `bridge:${bridgeTarget}` ? "Submitting Bridge Tx…" : "Submit Hardened Bridge to L1"}
            </button>
          </div>
        </form>
      )}

      {/* Registry Table */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Registered Smart Contracts ({snapshot.sponsoredContracts.length})
          </h2>
          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#198754] dark:text-[#56D39A]">
            <ShieldCheck className="h-3.5 w-3.5" /> target_scope == Some(contract)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Contract / Grant</th>
                <th>Status</th>
                <th className="text-right">Approved Cap</th>
                <th className="text-right">Used / Remaining</th>
                <th className="text-right">Per-Tx / Epoch Limit</th>
                <th className="text-right">Expiry / Action</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.sponsoredContracts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]">
                    No smart contracts are registered in the Pool 4 Sponsorship Registry yet.{" "}
                    <Link to="/apply?pool=4" className="fs-link font-medium">
                      Submit a Pool 4 sponsorship grant proposal →
                    </Link>
                  </td>
                </tr>
              ) : (
                snapshot.sponsoredContracts.map((sc) => {
                  const l1 = computeL1SponsorTelemetry(
                    sc.approvedAllocation,
                    l1SponsorStatus,
                    sc.targetContract,
                    snapshot.chainId
                  );
                  const displayUsed = l1 && l1.l1Spent > sc.spentAmount ? l1.l1Spent : sc.spentAmount;
                  const rem = l1
                    ? l1.l1Remaining
                    : sc.approvedAllocation > sc.spentAmount
                      ? sc.approvedAllocation - sc.spentAmount
                      : 0n;
                  const expired = snapshot.blockTimestampMs >= sc.expiresAt;
                  return (
                    <tr key={sc.targetContract}>
                      <td data-pii="true" className="ph-no-capture">
                        <div className="font-medium text-[#111113] dark:text-white">
                          {sc.projectTitle || `Proposal #${sc.proposalId}`}
                        </div>
                        <div className="mt-0.5 inline-flex items-center gap-1">
                          <a
                            href={`${net.explorerUrl}/contract/${sc.targetContract}`}
                            target="_blank"
                            rel="noreferrer"
                            className="fs-link inline-flex items-center gap-1 font-mono text-[12px]"
                          >
                            {shortHex(sc.targetContract, 14, 8)}{" "}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                          <CopyButton value={sc.targetContract} label="Copy contract address" />
                        </div>
                      </td>
                      <td>
                        <span
                          className={
                            sc.active && !expired ? "fs-pill-shielded" : "fs-pill-muted"
                          }
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          {sc.active ? (expired ? "Expired" : "Active") : "Closed"}
                        </span>
                      </td>
                      <td className="text-right font-mono font-semibold tabular-nums">
                        {formatFort(sc.approvedAllocation, 2)} FORT
                      </td>
                      <td className="text-right font-mono tabular-nums">
                        <div
                          title={
                            l1
                              ? `L1 Paymaster live gas burned: ${formatFort(l1.l1Spent, 18)} FORT (DAO settled: ${formatFort(sc.spentAmount, 18)} FORT)`
                              : `${formatFort(sc.spentAmount, 18)} FORT`
                          }
                        >
                          {formatFortMetric(displayUsed)} {l1 ? "L1 used" : "used"}
                        </div>
                        <div
                          className="text-[11px] text-[#198754] dark:text-[#56D39A]"
                          title={`${formatFort(rem, 18)} FORT`}
                        >
                          {formatFortRemaining(rem, sc.approvedAllocation)} left
                        </div>
                      </td>
                      <td className="text-right font-mono text-[12px] tabular-nums">
                        <div>{formatFort(sc.maxFeePerTx, 8)} / tx</div>
                        <div className="text-[#71717A] dark:text-[#8B949E]">
                          {l1 && l1.l1EpochSpent > 0n
                            ? `${formatFortMetric(l1.l1EpochSpent)} / ${formatFort(sc.maxSpendPerEpoch, 2)} epoch`
                            : `${formatFort(sc.maxSpendPerEpoch, 2)} / epoch`}
                        </div>
                      </td>
                      <td className="text-right">
                        <div className="font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                          {new Date(sc.expiresAt).toLocaleDateString()}
                        </div>
                        {sc.active &&
                          !expired &&
                          rem > 0n &&
                          l1SponsorStatus?.sponsor_id &&
                          l1SponsorStatus.chain_id === snapshot.chainId &&
                          (l1SponsorStatus.funded === false ||
                            BigInt(l1SponsorStatus.remaining_budget || "0") === 0n) && (
                            <button
                              type="button"
                              disabled={!walletSession || busy === `bridge:${sc.targetContract}`}
                              onClick={() => handleBridge(sc.targetContract)}
                              className="fs-btn-emerald mt-1 py-1 text-[11px]"
                            >
                              <Fuel className="h-3 w-3" /> Bridge to L1
                            </button>
                          )}
                        {sc.active && expired && (
                          <button
                            type="button"
                            disabled={!walletSession || busy === sc.targetContract}
                            onClick={() => handleReclaim(sc.targetContract)}
                            className="fs-btn-secondary mt-1 py-1 text-[11px]"
                          >
                            <RefreshCcw className="h-3 w-3" /> Reclaim
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
