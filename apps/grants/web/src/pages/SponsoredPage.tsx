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
import { formatFort, formatFortMetric, formatFortRemaining, shortHex } from "../codec/fip4";
import {
  encodeBridgePool4ToL1Calldata,
  encodeReclaimSponsorshipCalldata,
} from "../api/daoClient";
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

  const pool4 = snapshot.pools[4];
  const net = NETWORKS[snapshot.chainId];

  const handleBridge = async (target: string) => {
    const sid = l1SponsorStatus?.sponsor_id;
    if (!sid) {
      setErr("L1 paymaster sponsor_id is not configured on this server.");
      return;
    }
    setBusy(`bridge:${target}`);
    setMsg(null);
    setErr(null);
    try {
      const hash = await onExecuteTx(
        "Bridge Pool 4 Allocation to L1 Paymaster",
        encodeBridgePool4ToL1Calldata(target, sid)
      );
      if (hash) setMsg(`Bridged Pool 4 allocation to L1 FIP-103 paymaster! Tx: ${hash}`);
    } catch (e: unknown) {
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
              <Fuel className="h-3 w-3 shrink-0" /> Pool 4, 5% (5M FORT, 20y)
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
              500K genesis, 225K/yr (18,750/mo)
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
            <div className="fs-label">DAO Pool 4 Settled On-Chain</div>
            <div
              className="mt-1 font-mono text-[18px] font-semibold tabular-nums text-[#111113] dark:text-white"
              title={`${formatFort(pool4.claimed, 18)} FORT`}
            >
              {formatFortMetric(pool4.claimed)}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
              Recorded in FortitudeGrantsDAO custody (separate from L1 paymaster telemetry)
            </div>
          </div>
        </div>
      </div>

      {/* `[DAO-001]` Separate Layer-1 FIP-103 Paymaster Telemetry (never conflated with DAO Pool 4 accounting) */}
      {l1SponsorStatus && l1SponsorStatus.chain_id === snapshot.chainId && (
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <h2 className="text-[13.5px] font-semibold text-[#111113] dark:text-white">
              Layer-1 FIP-103 Paymaster Budget (Consensus Node Telemetry)
            </h2>
            <span className={l1SponsorStatus.active ? "fs-pill-shielded" : "fs-pill-muted"}>
              {l1SponsorStatus.active ? "L1 Paymaster Active" : "L1 Paymaster Inactive"}
            </span>
          </div>
          <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] sm:grid-cols-3 sm:divide-x sm:divide-y-0 dark:divide-[#20242C]">
            <div className="p-3.5">
              <div className="fs-label">L1 Remaining Budget</div>
              <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums text-[#198754] dark:text-[#56D39A]">
                {formatFortMetric(BigInt(l1SponsorStatus.remaining_budget || "0"))}
              </div>
              <div className="mt-0.5 text-[11px] text-[#71717A] dark:text-[#8B949E]">
                Direct L1 sponsor registry balance
              </div>
            </div>
            <div className="p-3.5">
              <div className="fs-label">L1 Current Epoch Spent</div>
              <div className="mt-1 font-mono text-[15px] font-semibold tabular-nums text-[#111113] dark:text-white">
                {formatFortMetric(BigInt(l1SponsorStatus.epoch_spent || "0"))}
              </div>
              <div className="mt-0.5 text-[11px] text-[#71717A] dark:text-[#8B949E]">
                Actual L1 gas burned this epoch
              </div>
            </div>
            <div className="p-3.5">
              <div className="fs-label">L1 Per-Tx / Per-Epoch Ceiling</div>
              <div className="mt-1 font-mono text-[13px] font-semibold tabular-nums text-[#111113] dark:text-white">
                {l1SponsorStatus.max_fee_per_tx
                  ? `${formatFort(BigInt(l1SponsorStatus.max_fee_per_tx), 8)} / tx`
                  : "—"}
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                {l1SponsorStatus.max_spend_per_epoch
                  ? `${formatFort(BigInt(l1SponsorStatus.max_spend_per_epoch), 2)} / epoch`
                  : l1SponsorStatus.reason || "Not funded on L1"}
              </div>
            </div>
          </div>
        </div>
      )}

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
                  const rem =
                    sc.approvedAllocation > sc.spentAmount
                      ? sc.approvedAllocation - sc.spentAmount
                      : 0n;
                  const expired = snapshot.blockTimestampMs >= sc.expiresAt;
                  return (
                    <tr key={sc.targetContract}>
                      <td>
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
                        <div title={`${formatFort(sc.spentAmount, 18)} FORT`}>
                          {formatFortMetric(sc.spentAmount)} used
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
                          {formatFort(sc.maxSpendPerEpoch, 2)} / epoch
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
