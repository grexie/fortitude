import React from "react";
import type { ProgramConfig } from "../api/types";

interface RewardTableProps {
  config: ProgramConfig | null;
}

const ROWS: Array<{
  key: "critical" | "high" | "medium" | "low" | "info";
  label: string;
  pillClass: string;
  scope: string;
  pre: string;
  post: string;
}> = [
  {
    key: "critical",
    label: "Critical",
    pillClass: "fs-pill-red",
    scope: "Consensus halt or split, forged proof, fund theft, supply inflation",
    pre: "2,500 to 5,000 FORT",
    post: "2,500 to 5,000 FORT",
  },
  {
    key: "high",
    label: "High",
    pillClass: "fs-pill-amber",
    scope: "Privacy leak, contract auth bypass, unauthorized state change, sustained DoS",
    pre: "800 to 2,000 FORT",
    post: "800 to 2,000 FORT",
  },
  {
    key: "medium",
    label: "Medium",
    pillClass: "fs-pill-purple",
    scope: "Bounded DoS, gas metering bugs, griefing, RPC or wallet flaws",
    pre: "200 to 600 FORT",
    post: "100 to 300 FORT",
  },
  {
    key: "low",
    label: "Low",
    pillClass: "fs-pill-muted",
    scope: "Minor validation edge cases and defense-in-depth gaps",
    pre: "40 to 150 FORT",
    post: "20 to 75 FORT",
  },
  {
    key: "info",
    label: "Informational",
    pillClass: "fs-pill-muted",
    scope: "Hardening notes and clarity improvements",
    pre: "10 to 20 FORT",
    post: "Credit only",
  },
];

export const RewardTable: React.FC<RewardTableProps> = ({ config }) => {
  const phase = config?.phase ?? "pre-mainnet";
  return (
    <div className="fs-card overflow-hidden">
      <div className="fs-card-header">
        <div>
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Reward bands
          </h2>
          <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
            Paid in FORT based on verified impact. Discretionary contributor tips may also be awarded.
          </p>
        </div>
        <span className={phase === "mainnet" ? "fs-pill-shielded" : "fs-pill-purple"}>
          {phase === "mainnet" ? "Mainnet active" : phase === "maranaia" ? "Maranaia" : "Pre-mainnet active"}
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="fs-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Scope</th>
              <th>Pre-mainnet</th>
              <th>Post-mainnet</th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map((r) => (
              <tr key={r.key}>
                <td>
                  <span className={r.pillClass}>{r.label}</span>
                </td>
                <td className="text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">{r.scope}</td>
                <td className="whitespace-nowrap font-mono text-[12.5px] font-semibold tabular-nums">
                  {r.pre}
                </td>
                <td className="whitespace-nowrap font-mono text-[12.5px] font-semibold tabular-nums">
                  {r.post}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
