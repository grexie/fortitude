import React, { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  CheckCircle2,
  ExternalLink,
  FilePlus2,
  Fuel,
  Info,
  ShieldCheck,
  Wallet,
} from "lucide-react";
import {
  DAO_POOLS,
  NETWORKS,
  type DaoStateSnapshot,
  type ParticipantRecord,
  type PoolId,
} from "../api/types";
import {
  ONE_FORT,
  formatFort,
  parseFortToWei,
  sha3Hex,
  shortHex,
} from "../codec/fip4";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import { encodeSubmitProposalCalldata } from "../api/daoClient";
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

  const effectiveUpfrontBps =
    poolId === 4 ? 0 : Math.min(4000, Math.max(0, Math.round(upfrontPct * 100)));
  const upfrontWei = (amountWei * BigInt(effectiveUpfrontBps)) / 10_000n;
  const linearWei = amountWei - upfrontWei;
  const specDigest = useMemo(() => sha3Hex(`${title.trim()}\n${specUri.trim()}`), [title, specUri]);
  const poolAcct = snapshot.pools[poolId];
  const poolMeta = DAO_POOLS.find((p) => p.id === poolId)!;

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
      if (poolId === 4 && !sponsoredContract.trim()) {
        throw new Error(
          "Enter the target smart contract address (fort1...) for Pool 4 sponsorship."
        );
      }

      const DAY_MS = 86_400_000n;
      const calldata = encodeSubmitProposalCalldata({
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

      const hash = await onExecuteTx("Submit Grant Proposal", calldata);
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
                      Vested: {formatFort(snapshot.pools[p.id].available, 0)} FORT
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
                <label className="fs-label mb-1 block">Requested Amount (FORT)</label>
                <input
                  value={amountFort}
                  onChange={(e) => setAmountFort(e.target.value)}
                  placeholder={poolId === 4 ? "100" : "10000"}
                  className="fs-input font-mono"
                  required
                />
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

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
              <div
                data-pii="true"
                className="ph-no-capture text-[12px] text-[#71717A] dark:text-[#8B949E]"
              >
                Shielded payout target:{" "}
                <strong className="font-mono text-[#111113] dark:text-white">
                  {myParticipant?.registered
                    ? `${myParticipant.handle} (${shortHex(myParticipant.spendPk, 10, 6)})`
                    : "Register forts3: first"}
                </strong>
              </div>
              <button type="submit" disabled={!walletSession || busy} className="fs-btn-primary">
                <FilePlus2 className="h-3.5 w-3.5" />
                {busy ? "Confirm in Honeypot…" : "Submit Proposal via Honeypot"}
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
