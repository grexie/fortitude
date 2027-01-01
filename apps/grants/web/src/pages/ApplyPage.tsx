import React, { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  ExternalLink,
  FilePlus2,
  Fuel,
  Info,
  ShieldCheck,
  Split,
  Wallet,
} from "lucide-react";
import {
  BUG_BOUNTY_PORTAL_URL,
  DAO_POOLS,
  NETWORKS,
  type DaoStateSnapshot,
  type ParticipantRecord,
  type PoolId,
} from "../api/types";
import {
  ONE_FORT,
  computeSplitPayout,
  formatFort,
  hexToBytes,
  isValidFortAddress,
  parseFortToWei,
  sha3Hex,
  shortHex,
} from "../codec/fip4";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import {
  encodeSubmitProposalCalldata,
  encodeSubmitProposalWithSplitCalldata,
} from "../api/daoClient";
import { VestingChart } from "../components/VestingChart";
import type { HoneypotSession } from "../wallet/honeypot";

interface ApplyPageProps {
  snapshot: DaoStateSnapshot;
  walletSession: HoneypotSession | null;
  myParticipant: ParticipantRecord | null;
  onExecuteTx: (label: string, dataHex: string) => Promise<string | null>;
}

export const ApplyPage: React.FC<ApplyPageProps> = ({
  snapshot,
  walletSession,
  myParticipant,
  onExecuteTx,
}) => {
  const [searchParams] = useSearchParams();
  const initialPool = Number(searchParams.get("pool") || 1);
  const [poolId, setPoolId] = useState<PoolId>(
    initialPool >= 1 && initialPool <= 4 ? (initialPool as PoolId) : 1
  );
  const [title, setTitle] = useState(() => searchParams.get("title") || "");
  const [specUri, setSpecUri] = useState(() => searchParams.get("spec") || "");
  const [amountFort, setAmountFort] = useState(
    () => searchParams.get("amount") || (initialPool === 4 ? "100" : "10000")
  );
  const [upfrontPct, setUpfrontPct] = useState(() => {
    const v = Number(searchParams.get("upfront"));
    return Number.isFinite(v) && searchParams.has("upfront") ? Math.min(40, Math.max(0, v)) : 15;
  });
  const [cliffDays, setCliffDays] = useState(() => {
    const v = Number(searchParams.get("cliff"));
    return Number.isFinite(v) && searchParams.has("cliff") ? Math.max(0, v) : 30;
  });
  const [vestingDays, setVestingDays] = useState(() => {
    const v = Number(searchParams.get("vesting"));
    return Number.isFinite(v) && searchParams.has("vesting") ? Math.max(1, v) : 180;
  });
  const [milestoneCount, setMilestoneCount] = useState(() => {
    const v = Number(searchParams.get("milestones"));
    return Number.isFinite(v) && searchParams.has("milestones") ? Math.min(12, Math.max(1, v)) : 3;
  });

  // Pool 4 Sponsored Contract Registry fields
  const [sponsoredContract, setSponsoredContract] = useState(
    () => searchParams.get("contract") || ""
  );
  const [maxFeePerTxFort, setMaxFeePerTxFort] = useState(
    () => searchParams.get("maxFee") || "0.0001"
  );
  const [maxSpendPerEpochFort, setMaxSpendPerEpochFort] = useState(
    () => searchParams.get("maxEpoch") || "5"
  );

  // Optional smart-contract payout split fields (submitProposalWithSplit, Pools 1-3)
  const [splitEnabled, setSplitEnabled] = useState(
    () => Boolean(searchParams.get("splitContract")) || Number(searchParams.get("splitPct") || 0) > 0
  );
  const [splitContract, setSplitContract] = useState(
    () => searchParams.get("splitContract") || ""
  );
  const [splitPctInput, setSplitPctInput] = useState(() => {
    const v = Number(searchParams.get("splitPct"));
    return Number.isFinite(v) && v >= 0 && v <= 100 ? String(v) : "0";
  });
  const [splitCalldataHex, setSplitCalldataHex] = useState(
    () => searchParams.get("splitCalldata") || ""
  );

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);

  const amountWei = useMemo(() => {
    try {
      return parseFortToWei(amountFort || "0");
    } catch {
      return 0n;
    }
  }, [amountFort]);

  const splitBps = useMemo(() => {
    if (poolId === 4 || !splitEnabled) return 0;
    const n = Number(splitPctInput);
    if (!Number.isFinite(n) || n <= 0) return 0;
    return Math.min(10_000, Math.max(0, Math.round(n * 100)));
  }, [poolId, splitEnabled, splitPctInput]);

  const splitValidationError = useMemo(() => {
    if (poolId === 4 || !splitEnabled || splitBps === 0) return null;
    const target = splitContract.trim();
    if (!target) return "Enter a deployed smart contract address (fort1...)";
    if (!isValidFortAddress(target)) {
      return "Smart contract recipient must be a valid Bech32m fort1... address";
    }
    if (
      snapshot.daoContract &&
      target.toLowerCase() === snapshot.daoContract.trim().toLowerCase()
    ) {
      return "Smart contract recipient cannot be FortitudeGrantsDAO itself";
    }
    const cd = splitCalldataHex.trim();
    if (cd && cd !== "0x") {
      try {
        const b = hexToBytes(cd);
        if (b.length > 256) return "Optional calldata must be at most 256 bytes";
        if (b.length >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0 && b[3] === 0) {
          return "Optional calldata cannot start with the zero (init) selector 0x00000000";
        }
      } catch {
        return "Optional calldata must be valid even-length hex (e.g. 0x12345678...)";
      }
    }
    return null;
  }, [poolId, splitEnabled, splitBps, splitContract, splitCalldataHex, snapshot.daoContract]);

  const splitPreview = useMemo(
    () => computeSplitPayout(amountWei, splitBps),
    [amountWei, splitBps]
  );

  const effectiveUpfrontBps =
    poolId === 4 ? 0 : Math.min(4000, Math.max(0, Math.round(upfrontPct * 100)));
  const upfrontWei = (amountWei * BigInt(effectiveUpfrontBps)) / 10_000n;
  const linearWei = amountWei - upfrontWei;
  const specDigest = useMemo(() => sha3Hex(`${title.trim()}\n${specUri.trim()}`), [title, specUri]);
  const poolAcct = snapshot.pools[poolId];
  const poolMeta = DAO_POOLS.find((p) => p.id === poolId)!;
  const maxProposalWei = BigInt(poolMeta.maxProposalFort) * ONE_FORT;
  const exceedsProposalCap = amountWei > maxProposalWei;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setTxHash(null);
    setBusy(true);
    try {
      if (!walletSession) throw new Error("Connect your Honeypot wallet first.");
      if (!title.trim()) throw new Error("Enter a proposal title.");
      if (title.trim().length > 160) {
        throw new Error("Proposal title must be at most 160 characters.");
      }
      if (amountWei <= 0n) throw new Error("Requested FORT amount must be greater than zero.");
      if (exceedsProposalCap) {
        throw new Error(
          `Requested amount exceeds Pool ${poolId} single-proposal ceiling (${poolMeta.maxProposalFort.toLocaleString()} FORT).`
        );
      }
      if (poolId === 4 && !sponsoredContract.trim()) {
        throw new Error(
          "Enter the target smart contract address (fort1...) for Pool 4 sponsorship."
        );
      }
      if (splitValidationError) {
        throw new Error(splitValidationError);
      }

      const DAY_MS = 86_400_000n;
      const useContractSplit = poolId !== 4 && splitEnabled && splitBps > 0;
      const calldata = useContractSplit
        ? encodeSubmitProposalWithSplitCalldata({
            poolId,
            title,
            specUri,
            specHashHex: specDigest,
            requestedAmountWei: amountWei,
            upfrontBps: effectiveUpfrontBps,
            cliffDurationMs: BigInt(Math.max(0, cliffDays)) * DAY_MS,
            vestingDurationMs: BigInt(Math.max(0, vestingDays)) * DAY_MS,
            milestoneCount,
            contractRecipient: splitContract.trim(),
            contractShareBps: splitBps,
            contractCalldataHex: splitCalldataHex.trim() || undefined,
            daoContract: snapshot.daoContract,
          })
        : encodeSubmitProposalCalldata({
            poolId,
            title,
            specUri,
            specHashHex: specDigest,
            requestedAmountWei: amountWei,
            upfrontBps: effectiveUpfrontBps,
            cliffDurationMs: poolId === 4 ? 0n : BigInt(Math.max(0, cliffDays)) * DAY_MS,
            vestingDurationMs: BigInt(Math.max(0, vestingDays)) * DAY_MS,
            milestoneCount: poolId === 4 ? 1 : milestoneCount,
            sponsoredContract: poolId === 4 ? sponsoredContract : undefined,
            maxFeePerTxWei: poolId === 4 ? parseFortToWei(maxFeePerTxFort) : 0n,
            maxSpendPerEpochWei: poolId === 4 ? parseFortToWei(maxSpendPerEpochFort) : 0n,
          });

      const hash = await onExecuteTx(
        useContractSplit ? "Submit Grant Proposal (With Contract Split)" : "Submit Grant Proposal",
        calldata
      );
      if (hash) setTxHash(hash);
    } catch (e: unknown) {
      console.error("[grants:apply] submitProposal failed", formatErrorDetails(e));
      setErr(e instanceof Error ? e.message : "Failed to submit proposal");
    } finally {
      setBusy(false);
    }
  };

  const net = NETWORKS[snapshot.chainId];

  return (
    <div className="space-y-4">
      <div className="border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[#111113] dark:text-white">
          Submit a Grant Application
        </h1>
        <p className="mt-0.5 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
          Open to anyone registered on-chain with a validated Honeypot{" "}
          <code className="font-mono">forts3:</code> receiving address. Per-grant vesting terms are
          enforced directly by <code className="font-mono">FortitudeGrantsDAO</code>.
        </p>
      </div>

      {/* Confidential Bug Bounty Disclosure Redirect (Zero Exploit Submissions in Public Grants DAO) */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-[12.5px] ${
          poolId === 3
            ? "border-[#F5D08A] bg-[#FFFBEB] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]"
            : "border-[#E5E5E0] bg-[#FAFAF8] text-[#52525B] dark:border-[#262932] dark:bg-[#15171C] dark:text-[#A1A1AA]"
        }`}
      >
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#D97706] dark:text-[#FBBF24]" />
          <span>
            <strong className="text-[#111113] dark:text-white">
              Reporting a security vulnerability or exploit?
            </strong>{" "}
            <strong>NEVER</strong> submit vulnerabilities or PoCs to the public Grants DAO. Pool 3
            (4.9M FORT, 70% of Role 3) funds public audits &amp; research only. Submit confidential
            disclosures to the dedicated 2.1M FORT Bug Bounty Program.
          </span>
        </div>
        <a
          href={BUG_BOUNTY_PORTAL_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="fs-btn-secondary shrink-0 py-1 text-[12px]"
        >
          bounty.fortitude.grexie.com <ExternalLink className="h-3 w-3" />
        </a>
      </div>

      {/* Registration Guard */}
      {(!walletSession || !myParticipant?.registered) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#CFE2F3] bg-[#F0F7FC] px-4 py-2.5 text-[12.5px] text-[#065A87] dark:border-[#1F3A52] dark:bg-[#102030] dark:text-[#DDD6FE]">
          <div className="flex items-center gap-2">
            <Info className="h-4 w-4 shrink-0" />
            <span>
              {!walletSession
                ? "Connect your Honeypot wallet and register your forts3: receiving address before submitting."
                : "Your connected Honeypot wallet is not registered yet. Register your handle and forts3: receiving address once so awarded vested grants pay directly into Honeypot."}
            </span>
          </div>
          <Link to="/reputation" className="fs-btn-primary py-1 text-[12px]">
            Register Profile →
          </Link>
        </div>
      )}

      {txHash && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-4 py-2.5 text-[12.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#7CE0B0]">
          <span className="flex items-start gap-2 font-medium leading-relaxed">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Grant proposal submitted on-chain, Tx:{" "}
              <code className="font-mono">{shortHex(txHash, 12, 8)}</code>
            </span>
          </span>
          <a
            href={`${net.explorerUrl}/tx/${txHash}`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-semibold underline"
          >
            View on Fortscan <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      )}

      {err && (
        <div className="rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-4 py-2.5 text-[12.5px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {err}
        </div>
      )}

      <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Form Inputs */}
        <div className="fs-card overflow-hidden lg:col-span-7">
          <div className="fs-card-header">
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              Proposal Specification &amp; Vesting Terms
            </h2>
            <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
              FIP-116 §5.1
            </span>
          </div>

          <div className="space-y-4 p-4">
            <div>
              <label className="fs-label mb-2 block">1. Target Ring-Fenced Pool</label>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {DAO_POOLS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setPoolId(p.id);
                      if (p.id === 4) {
                        if (amountFort === "10000" || amountFort === "") {
                          setAmountFort("100");
                        }
                        if (vestingDays > 365) {
                          setVestingDays(365);
                        }
                      } else if (poolId === 4 && amountFort === "100") {
                        setAmountFort("10000");
                      }
                    }}
                    className={`rounded-lg border p-3 text-left transition-colors ${
                      poolId === p.id
                        ? "border-[#4E2A9E] bg-[#F0F7FC] dark:border-[#C4B5FD] dark:bg-[#102030]"
                        : "border-[#E5E5E0] hover:bg-[#FAFAF8] dark:border-[#23272F] dark:hover:bg-[#171A21]"
                    }`}
                  >
                    <div className="flex items-center justify-between text-[12.5px] font-semibold text-[#111113] dark:text-white">
                      <span>
                        Pool {p.id}: {p.shortName}
                      </span>
                      <span className="font-mono text-[11px] text-[#71717A]">{p.sharePct}%</span>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                      Vested: {formatFort(snapshot.pools[p.id].available, 0)} · Max{" "}
                      {(p.maxProposalFort / 1_000).toFixed(0)}K/prop
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <div className="mb-1 flex items-center justify-between">
                  <label className="fs-label block">2. Proposal Title</label>
                  <span className="font-mono text-[10.5px] text-[#71717A] dark:text-[#8B949E]">
                    {title.length}/160
                  </span>
                </div>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  maxLength={160}
                  placeholder="e.g. Open-Source Forlica Static Analyzer & VS Code Extension"
                  className="fs-input"
                  required
                />
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="fs-label block">Requested Amount (FORT)</label>
                  <span className="font-mono text-[10.5px] text-[#71717A] dark:text-[#8B949E]">
                    Max {(poolMeta.maxProposalFort / 1_000).toFixed(0)}K
                  </span>
                </div>
                <input
                  value={amountFort}
                  onChange={(e) => setAmountFort(e.target.value)}
                  placeholder={poolId === 4 ? "100" : "10000"}
                  className="fs-input font-mono"
                  required
                />
                {exceedsProposalCap && (
                  <div className="mt-1 text-[11px] font-medium text-[#B91C1C] dark:text-[#FCA5A5]">
                    Exceeds Pool {poolId} ceiling ({poolMeta.maxProposalFort.toLocaleString()} FORT)
                  </div>
                )}
              </div>
            </div>

            <div>
              <label className="fs-label mb-1 block">
                3. Public Specification / GitHub / IPFS URI
              </label>
              <input
                value={specUri}
                onChange={(e) => setSpecUri(e.target.value)}
                placeholder="https://github.com/your-org/fortitude-grant-proposal"
                className="fs-input font-mono text-[12px]"
              />
              <div className="mt-1 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                On-chain SHA3-256 specHash: {shortHex(specDigest, 18, 12)}
              </div>
            </div>

            {/* Per-Grant Vesting Terms Designer */}
            <div className="space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 dark:border-[#20242C] dark:bg-[#0E1015]">
              <div className="flex items-center justify-between">
                <h3 className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                  4. {poolId === 4 ? "Sponsorship Cap & Validity Window" : "Per-Grant Vesting Terms"}
                </h3>
                <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                  {poolId === 4 ? "FIP-103 · 0d cliff" : "claimGrantVested()"}
                </span>
              </div>

              {poolId !== 4 ? (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div>
                    <label className="fs-label mb-1 block">Upfront (0–40%)</label>
                    <input
                      type="number"
                      min={0}
                      max={40}
                      value={upfrontPct}
                      onChange={(e) =>
                        setUpfrontPct(Math.min(40, Math.max(0, Number(e.target.value))))
                      }
                      className="fs-input font-mono"
                    />
                  </div>
                  <div>
                    <label className="fs-label mb-1 block">Cliff (Days)</label>
                    <input
                      type="number"
                      min={0}
                      max={365}
                      value={cliffDays}
                      onChange={(e) => setCliffDays(Math.max(0, Number(e.target.value)))}
                      className="fs-input font-mono"
                    />
                  </div>
                  <div>
                    <label className="fs-label mb-1 block">Linear Vest (Days)</label>
                    <input
                      type="number"
                      min={0}
                      max={1460}
                      value={vestingDays}
                      onChange={(e) => setVestingDays(Math.max(0, Number(e.target.value)))}
                      className="fs-input font-mono"
                    />
                  </div>
                  <div>
                    <label className="fs-label mb-1 block">Milestones (1–12)</label>
                    <input
                      type="number"
                      min={1}
                      max={12}
                      value={milestoneCount}
                      onChange={(e) =>
                        setMilestoneCount(Math.min(12, Math.max(1, Number(e.target.value))))
                      }
                      className="fs-input font-mono"
                    />
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-[12px] text-[#0F5132] dark:text-[#56D39A]">
                    <Fuel className="h-4 w-4 shrink-0" />
                    Pool 4 allocations come strictly from already-vested funds and can ONLY settle
                    FIP-103 consensus fees for the registered contract below (0% upfront withdrawal).
                  </div>
                  <div>
                    <label className="fs-label mb-1 block">
                      Target Smart Contract Address (fort1...)
                    </label>
                    <input
                      value={sponsoredContract}
                      onChange={(e) => setSponsoredContract(e.target.value)}
                      placeholder="fort1..."
                      data-pii="true"
                      className="ph-no-capture fs-input font-mono"
                      required
                    />
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="fs-label mb-1 block">Max Fee / Tx (FORT)</label>
                      <input
                        value={maxFeePerTxFort}
                        onChange={(e) => setMaxFeePerTxFort(e.target.value)}
                        className="fs-input font-mono"
                      />
                    </div>
                    <div>
                      <label className="fs-label mb-1 block">Max Spend / Epoch (FORT)</label>
                      <input
                        value={maxSpendPerEpochFort}
                        onChange={(e) => setMaxSpendPerEpochFort(e.target.value)}
                        className="fs-input font-mono"
                      />
                    </div>
                    <div>
                      <label className="fs-label mb-1 block">Grant Validity (Days)</label>
                      <input
                        type="number"
                        min={7}
                        max={365}
                        value={Math.min(365, vestingDays)}
                        onChange={(e) => setVestingDays(Math.min(365, Math.max(7, Number(e.target.value))))}
                        className="fs-input font-mono"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Optional Smart-Contract Payout Split Delivery (submitProposalWithSplit, Pools 1-3) */}
            {poolId !== 4 && (
              <div className="overflow-hidden rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] dark:border-[#20242C] dark:bg-[#0E1015]">
                <button
                  type="button"
                  onClick={() => setSplitEnabled((v) => !v)}
                  className="flex w-full items-center justify-between gap-3 px-3.5 py-3 text-left transition-colors hover:bg-[#F3F3EF] dark:hover:bg-[#151821]"
                >
                  <div className="flex items-center gap-2">
                    <Split className="h-4 w-4 shrink-0 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                    <div>
                      <div className="text-[12.5px] font-semibold text-[#111113] dark:text-white">
                        5. Split grant payouts to a smart contract (optional)
                      </div>
                      <div className="text-[11px] text-[#71717A] dark:text-[#8B949E]">
                        {splitEnabled && splitBps > 0
                          ? `${((10_000 - splitBps) / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% Honeypot Wallet · ${(splitBps / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% Smart Contract (submitProposalWithSplit)`
                          : "Default: 100% shielded payout to your Honeypot wallet (submitProposal)"}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={
                        splitEnabled && splitBps > 0 ? "fs-pill-purple" : "fs-pill-muted"
                      }
                    >
                      {splitEnabled && splitBps > 0
                        ? `${(splitBps / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% Split`
                        : "Optional"}
                    </span>
                    {splitEnabled ? (
                      <ChevronUp className="h-4 w-4 text-[#71717A]" />
                    ) : (
                      <ChevronDown className="h-4 w-4 text-[#71717A]" />
                    )}
                  </div>
                </button>

                {splitEnabled && (
                  <div className="space-y-3.5 border-t border-[#E5E5E0] p-3.5 dark:border-[#20242C]">
                    <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                      Route a fixed percentage (<strong>0%–100%</strong>) of every vested{" "}
                      <code className="font-mono">claimGrantVested</code> disbursement directly to
                      an on-chain smart contract (e.g., a multisig, treasury splitter, or protocol
                      vault) while the remainder pays shielded to your Honeypot wallet. At{" "}
                      <strong>0%</strong>, standard <code className="font-mono">submitProposal</code>{" "}
                      is used.
                    </p>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <div className="sm:col-span-2">
                        <label className="fs-label mb-1 block">
                          Smart Contract Recipient (fort1...)
                        </label>
                        <input
                          value={splitContract}
                          onChange={(e) => setSplitContract(e.target.value)}
                          placeholder="fort1... (must have deployed contract code)"
                          data-pii="true"
                          className="ph-no-capture fs-input font-mono text-[12px]"
                        />
                      </div>
                      <div>
                        <label className="fs-label mb-1 block">Contract Share (0–100%)</label>
                        <input
                          type="number"
                          min={0}
                          max={100}
                          step="1"
                          value={splitPctInput}
                          onChange={(e) => {
                            const raw = e.target.value;
                            if (raw === "") {
                              setSplitPctInput("0");
                              return;
                            }
                            const n = Number(raw);
                            if (Number.isFinite(n)) {
                              setSplitPctInput(String(Math.min(100, Math.max(0, n))));
                            }
                          }}
                          className="fs-input font-mono"
                        />
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <input
                        type="range"
                        min={0}
                        max={100}
                        step={1}
                        value={Math.round(splitBps / 100)}
                        onChange={(e) => setSplitPctInput(e.target.value)}
                        aria-label="Smart contract payout percentage"
                        className="w-full accent-[#4E2A9E]"
                      />
                      <div className="flex flex-wrap items-center justify-between font-mono text-[11.5px]">
                        <span className="text-[#157347] dark:text-[#6EE7B7]">
                          Honeypot Wallet: {((10_000 - splitBps) / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% (
                          {formatFort(splitPreview.walletPart, 2)} FORT)
                        </span>
                        <span className="text-[#4E2A9E] dark:text-[#C4B5FD]">
                          Smart Contract: {(splitBps / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% (
                          {formatFort(splitPreview.contractPart, 2)} FORT)
                        </span>
                      </div>
                      <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#E5E5E0] dark:bg-[#22252E]">
                        <div
                          style={{ width: `${(10_000 - splitBps) / 100}%` }}
                          className="bg-[#157347] transition-all"
                        />
                        <div
                          style={{ width: `${splitBps / 100}%` }}
                          className="bg-[#4E2A9E] transition-all"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="fs-label mb-1 flex items-center gap-1">
                        <Code2 className="h-3 w-3" /> Optional Calldata Hex (passed to contract,
                        max 256 bytes)
                      </label>
                      <input
                        value={splitCalldataHex}
                        onChange={(e) => setSplitCalldataHex(e.target.value)}
                        placeholder="0x (leave blank for plain custody deposit)"
                        className="fs-input font-mono text-[12px]"
                      />
                    </div>

                    {splitValidationError && (
                      <div className="rounded-md border border-[#F5C2C7] bg-[#FEF2F2] px-3 py-1.5 text-[11.5px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
                        {splitValidationError}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
              <div
                data-pii="true"
                className="ph-no-capture text-[12px] text-[#71717A] dark:text-[#8B949E]"
              >
                {splitBps === 10_000 ? (
                  <>
                    100% Smart Contract delivery:{" "}
                    <strong className="font-mono text-[#4E2A9E] dark:text-[#C4B5FD]">
                      {shortHex(splitContract.trim(), 12, 6)}
                    </strong>
                  </>
                ) : (
                  <>
                    Shielded payout target:{" "}
                    <strong className="font-mono text-[#111113] dark:text-white">
                      {myParticipant?.registered
                        ? `${myParticipant.handle} (${shortHex(myParticipant.spendPk, 10, 6)})`
                        : "Register forts3: first"}
                    </strong>
                    {splitBps > 0 && (
                      <span className="ml-1 font-mono text-[#4E2A9E] dark:text-[#C4B5FD]">
                        + {(splitBps / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% to contract
                      </span>
                    )}
                  </>
                )}
              </div>
              <button
                type="submit"
                disabled={!walletSession || busy || exceedsProposalCap || Boolean(splitValidationError)}
                className="fs-btn-primary"
              >
                <FilePlus2 className="h-3.5 w-3.5" />
                {busy
                  ? "Confirm in Honeypot…"
                  : splitBps > 0
                    ? "Submit Split Proposal via Honeypot"
                    : "Submit Proposal via Honeypot"}
              </button>
            </div>
          </div>
        </div>

        {/* Live Vesting Preview Panel */}
        <div className="space-y-4 lg:col-span-5">
          <div className="fs-card overflow-hidden">
            <div className="fs-card-header">
              <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                {poolId === 4 ? "Sponsorship Allowance Preview" : "Live Grant Vesting Preview"}
              </h3>
              <span className="fs-badge-value tabular-nums">
                {formatFort(amountWei, 2)} FORT
              </span>
            </div>

            <div className="space-y-4 p-4">
              {poolId !== 4 ? (
                <>
                  <VestingChart
                    totalAmountWei={amountWei > 0n ? amountWei : 1000n * ONE_FORT}
                    upfrontBps={effectiveUpfrontBps}
                    cliffDays={cliffDays}
                    vestingDays={vestingDays}
                    milestoneCount={milestoneCount}
                  />
                  <div className="grid grid-cols-2 gap-3 border-t border-[#E5E5E0] pt-3 text-[12px] dark:border-[#20242C]">
                    <div>
                      <div className="fs-label">Upfront Unlock (Day 0)</div>
                      <div className="font-mono font-semibold tabular-nums">
                        {formatFort(upfrontWei, 2)} FORT ({upfrontPct}%)
                      </div>
                    </div>
                    <div>
                      <div className="fs-label">Linear Vesting Principal</div>
                      <div className="font-mono font-semibold tabular-nums">
                        {formatFort(linearWei, 2)} FORT
                      </div>
                    </div>
                    <div>
                      <div className="fs-label">Per-Milestone Cap</div>
                      <div className="font-mono font-semibold tabular-nums">
                        {milestoneCount > 0
                          ? `${formatFort(amountWei / BigInt(milestoneCount), 2)} FORT`
                          : "—"}
                      </div>
                    </div>
                    <div>
                      <div className="fs-label">Full Unlock Horizon</div>
                      <div className="font-mono font-semibold tabular-nums">
                        Day {cliffDays + vestingDays}
                      </div>
                    </div>
                  </div>
                  {splitBps > 0 && (
                    <div className="rounded-lg border border-[#DDD6FE] bg-[#F5F3FF] p-3 text-[12px] dark:border-[#31255A] dark:bg-[#19152B]">
                      <div className="flex items-center justify-between font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                        <span className="flex items-center gap-1.5">
                          <Split className="h-3.5 w-3.5" />
                          Smart-Contract Split Delivery
                        </span>
                        <span className="font-mono">
                          {((10_000 - splitBps) / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}% /{" "}
                          {(splitBps / 100).toFixed(splitBps % 100 === 0 ? 0 : 2)}%
                        </span>
                      </div>
                      <div className="mt-1.5 grid grid-cols-2 gap-2 font-mono text-[11.5px]">
                        <div>
                          <span className="fs-label block font-sans">To Honeypot Wallet</span>
                          <span className="font-semibold text-[#157347] dark:text-[#6EE7B7]">
                            {formatFort(splitPreview.walletPart, 2)} FORT
                          </span>
                        </div>
                        <div>
                          <span className="fs-label block font-sans">To Smart Contract</span>
                          <span className="font-semibold text-[#4E2A9E] dark:text-[#C4B5FD]">
                            {formatFort(splitPreview.contractPart, 2)} FORT
                          </span>
                        </div>
                      </div>
                      {splitContract.trim() && (
                        <div className="mt-1.5 truncate font-mono text-[11px] text-[#5B21B6] dark:text-[#C4B5FD]/80">
                          Contract: {splitContract.trim()}
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <div className="space-y-2 text-[12.5px] leading-relaxed text-[#4B5563] dark:text-[#9CA3AF]">
                  <p>
                    Pool 4 Sponsored Transaction grants have <strong>0d cliff</strong> and activate
                    immediately upon ratification. They do not pay transferable FORT to a wallet:
                    <strong> {formatFort(amountWei, 2)} FORT</strong> is earmarked strictly from
                    already-vested Pool 4 liquidity for <strong>{vestingDays} days</strong> so
                    Honeypot and paymasters can sponsor zero-FORT calls targeting your contract.
                  </p>
                  <p className="font-mono text-[12px] text-[#198754] dark:text-[#56D39A]">
                    At FIP-100 fixed rates (0.0000001 FORT / simple call), {formatFort(amountWei, 0)}{" "}
                    FORT covers ~{formatFort(amountWei * 10_000_000n, 0)} sponsored calls.
                  </p>
                </div>
              )}

              <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 text-[12px] text-[#4B5563] dark:border-[#20242C] dark:bg-[#171A21] dark:text-[#9CA3AF]">
                <div className="flex items-center gap-1.5 font-semibold text-[#111113] dark:text-white">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#198754] dark:text-[#56D39A]" />
                  Already-Vested Pool Safety Check
                </div>
                <div className="mt-1">
                  {poolMeta.name} currently has{" "}
                  <strong className="font-mono text-[#111113] dark:text-white">
                    {formatFort(poolAcct.available, 2)} FORT
                  </strong>{" "}
                  vested and available (any remaining unclaimed vesting is claimed automatically
                  from L1 when proposals are processed).
                  {amountWei > poolAcct.available && (
                    <span className="ml-1 font-medium text-[#D97706] dark:text-[#FBBF24]">
                      (Exceeds current vested liquidity; additional linear vesting must accrue
                      before final award.)
                    </span>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="fs-card p-4 text-[12px] leading-relaxed text-[#4B5563] dark:text-[#9CA3AF]">
            <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-[#111113] dark:text-white">
              <Wallet className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
              Shielded Grant Reception in Honeypot
            </div>
            Once your grant passes reputation voting and timelock, claim unlocked tranches anytime
            via <code className="font-mono">claimGrantVested(proposalId, amount, sealedEnvelope)</code>.
            Honeypot seals a fresh OS-CSPRNG <strong>ML-KEM-1024 shielded FORT note</strong> using a
            one-time stealth key (<code className="font-mono">custody.emitSealedOutput</code>)—visible
            immediately inside Honeypot.
          </div>
        </div>
      </form>
    </div>
  );
};
