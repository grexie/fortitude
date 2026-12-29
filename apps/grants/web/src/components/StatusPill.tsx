import React, { useState } from "react";
import { Check, Copy } from "lucide-react";
import { DAO_POOLS, PROPOSAL_STATUS, type PoolId } from "../api/types";

export const PoolBadge: React.FC<{ poolId: PoolId }> = ({ poolId }) => {
  const pool = DAO_POOLS.find((p) => p.id === poolId) ?? DAO_POOLS[0];
  const colorMap: Record<PoolId, string> = {
    1: "fs-pill-certified",
    2: "fs-pill-purple",
    3: "fs-pill-amber",
    4: "fs-pill-shielded",
  };
  return (
    <span className={colorMap[poolId]}>
      Pool {pool.id} ({pool.shortName})
    </span>
  );
};

export const StatusPill: React.FC<{ status: number; poolId?: PoolId }> = ({
  status,
  poolId,
}) => {
  const meta =
    PROPOSAL_STATUS[status as keyof typeof PROPOSAL_STATUS] ?? {
      label: `Status ${status}`,
      tone: "slate",
    };
  const label = status === 3 && poolId === 4 ? "Awarded" : meta.label;
  const cls: Record<string, string> = {
    blue: "fs-pill-certified",
    amber: "fs-pill-amber",
    emerald: "fs-pill-shielded",
    red: "fs-pill-red",
    slate: "fs-pill-muted",
  };
  return <span className={cls[meta.tone]}>{label}</span>;
};

export const CopyButton: React.FC<{ value: string; label?: string }> = ({ value, label }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    void navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? "Copied" : label || "Copy to clipboard"}
      className="inline-flex items-center justify-center rounded p-1 text-[#71717A] transition-colors hover:bg-[#F7F7F5] hover:text-[#111113] dark:hover:bg-[#1E2129] dark:hover:text-white"
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-[#157347] dark:text-[#6EE7B7]" />
      ) : (
        <Copy className="h-3.5 w-3.5" />
      )}
    </button>
  );
};
