import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import type { ProgramConfig } from "../api/types";
import { KeyVerifierCard } from "../components/KeyVerifierCard";
import { RewardTable } from "../components/RewardTable";

interface OverviewPageProps {
  config: ProgramConfig | null;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ config }) => {
  const pt = config?.pool_telemetry;
  const availableFort =
    pt?.available_fort ?? pt?.pre_mainnet_bucket?.available_unreserved_fort ?? 105_000;
  const pendingFort = pt?.reserved_pending_fort ?? 0;
  const paidFort = pt?.paid_fort ?? 0;
  const liveRpc = pt?.live_rpc ?? false;

  return (
    <div className="space-y-6">
      <section className="fs-card px-6 py-7 sm:px-8">
        <h1 className="text-[26px] font-bold tracking-[-0.03em] text-[#111113] sm:text-[32px] dark:text-white">
          Fortitude Bug Bounty
        </h1>
        <p className="mt-2.5 max-w-2xl text-[14.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
          Report security issues in Fortitude and Honeypot. Reports are encrypted in your browser
          before upload.
        </p>

        <div className="mt-5 flex flex-wrap items-center gap-3">
          <Link to="/submit" className="fs-btn-primary h-[38px] px-4 text-[13px]">
            Submit a report <ArrowRight className="h-4 w-4" />
          </Link>
          <Link to="/disclosures" className="fs-btn-secondary h-[38px] px-4 text-[13px]">
            Disclosures
          </Link>
        </div>
      </section>

      <section className="fs-card px-5 py-4 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="fs-label">Available bounty pool</span>
              <span className="fs-pill-neutral text-[10px]">
                {liveRpc ? "Live on-chain" : config?.phase === "mainnet" ? "Mainnet" : "Pre-mainnet"}
              </span>
            </div>
            <div className="mt-1 font-mono text-[24px] font-bold tabular-nums text-[#157347] dark:text-[#6EE7B7]">
              {availableFort.toLocaleString()} FORT
            </div>
            <p className="mt-0.5 text-[12px] text-[#71717A] dark:text-[#9CA3AF]">
              {liveRpc
                ? "Live contract balance minus authorised and pending payments."
                : "Current balance minus authorised and pending payments."}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-6 text-right">
            <div>
              <div className="fs-label">Pending / authorised</div>
              <div className="mt-0.5 font-mono text-[14px] font-semibold tabular-nums text-[#111113] dark:text-white">
                {pendingFort.toLocaleString()} FORT
              </div>
            </div>
            <div>
              <div className="fs-label">Paid out</div>
              <div className="mt-0.5 font-mono text-[14px] font-semibold tabular-nums text-[#111113] dark:text-white">
                {paidFort.toLocaleString()} FORT
              </div>
            </div>
          </div>
        </div>
      </section>

      <RewardTable config={config} />

      <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="fs-card p-5">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Safe harbour
          </h2>
          <ul className="mt-3 list-disc space-y-2 pl-4 text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
            <li>Test on local nodes or Maranaia testnet, and avoid accessing other users&apos; funds or data.</li>
            <li>Accounts require only a passkey. No email, password, or identity check.</li>
            <li>Disclosures credit &quot;anonymous researcher&quot; by default unless you opt in.</li>
            <li>Accepted bugs are published after the fix ships, before payout claim.</li>
          </ul>
        </div>

        <div className="fs-card p-5">
          <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
            Submission limits
          </h2>
          <p className="mt-2 text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">
            Free to submit with no deposit. Limits apply across the web portal and MCP client.
          </p>
          <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-[12px]">
            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 dark:border-[#262932] dark:bg-[#101216]">
              <div className="text-[10.5px] text-[#71717A]">New reports</div>
              <div className="font-semibold">3 / 24h, 10 / 7d</div>
            </div>
            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 dark:border-[#262932] dark:bg-[#101216]">
              <div className="text-[10.5px] text-[#71717A]">Open reports</div>
              <div className="font-semibold">Max 5 at once</div>
            </div>
            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 dark:border-[#262932] dark:bg-[#101216]">
              <div className="text-[10.5px] text-[#71717A]">Replies</div>
              <div className="font-semibold">20 / 24h</div>
            </div>
            <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-2.5 dark:border-[#262932] dark:bg-[#101216]">
              <div className="text-[10.5px] text-[#71717A]">Attachments</div>
              <div className="font-semibold">20 / 24h</div>
            </div>
          </div>
        </div>
      </section>

      <details className="fs-card p-5">
        <summary className="cursor-pointer text-[14px] font-semibold text-[#111113] dark:text-white">
          Technical details: encryption, timestamping, and MCP
        </summary>
        <div className="mt-3 space-y-2 text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
          <p>
            Reports are encrypted locally with ML-KEM-1024, X25519, HKDF-SHA3-256, and AES-256-GCM
            before upload, and encrypted again at rest with a separate database key. Plaintext
            uploads are rejected.
          </p>
          <p>
            Pre-mainnet reports are timestamped on Base Mainnet via BlockTSA and imported to the
            Fortitude Mainnet (Chain 4134) bounty contract at launch.
          </p>
          <p>
            Connect an MCP client to{" "}
            <code className="font-mono">https://bounty.fortitude.grexie.com/mcp</code> (
            <a href="/skill/SKILL.md" className="fs-link">
              read skill guide
            </a>{" "}
            or{" "}
            <a href="/device" className="fs-link">
              approve a device code
            </a>
            ).
          </p>
        </div>
      </details>

      <KeyVerifierCard />
    </div>
  );
};
