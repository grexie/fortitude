import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  ArrowRight,
  CheckCircle2,
  Coins,
  ExternalLink,
  FilePlus2,
  FileText,
  Fuel,
  Layers,
  Lock,
  Search,
  ShieldCheck,
  Users,
} from "lucide-react";
import {
  BUG_BOUNTY_PORTAL_URL,
  DAO_POOLS,
  GENESIS_CONTRACTS_BY_CHAIN,
  NETWORKS,
  type DaoStateSnapshot,
  type PoolId,
} from "../api/types";
import { ONE_FORT, formatCompactFort, formatFort, shortHex } from "../codec/fip4";
import { CopyButton, PoolBadge, StatusPill } from "../components/StatusPill";

const GREXIE_POOLS_PRINCIPAL_WEI = 2_000_000n * ONE_FORT;

const TreasuryVestingChart: React.FC = () => {
  const w = 320;
  const h = 76;
  const padX = 6;
  const padY = 8;
  const maxVal = 30;

  const years = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20];
  const toCoord = (yr: number, mFort: number) => ({
    x: padX + (yr / 20) * (w - padX * 2),
    y: h - padY - (mFort / maxVal) * (h - padY * 2),
  });

  const daoCoords = years.map((y) => toCoord(y, 2.79 + 1.2555 * y));
  // Role 0 Grexie Dev Treasury (v0.9.5 FIP-101/FIP-119): 350K Block-0 + 7.65M linear over 10y -> 8.0M
  const grexieCoords = years.map((y) => toCoord(y, Math.min(8, 0.35 + 0.765 * y)));

  const daoPolyline = daoCoords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const grexiePolyline = grexieCoords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");

  return (
    <div className="flex h-full flex-col justify-between p-4">
      <div className="flex items-center justify-between">
        <span className="fs-label">Vesting Trajectory (20Y DAO vs 10Y Grexie Dev)</span>
        <span className="font-mono text-[11px] text-[#71717A] dark:text-[#9CA3AF]">
          FIP-101 / 119
        </span>
      </div>
      <div className="my-1.5">
        <svg viewBox={`0 0 ${w} ${h}`} className="h-[74px] w-full overflow-visible">
          {[0.25, 0.5, 0.75, 1].map((frac) => {
            const y = padY + (1 - frac) * (h - padY * 2);
            return (
              <line
                key={frac}
                x1={padX}
                y1={y}
                x2={w - padX}
                y2={y}
                className="stroke-[#E5E5E0] dark:stroke-[#262932]"
                strokeWidth="1"
                strokeDasharray="2 3"
              />
            );
          })}
          <polyline
            fill="none"
            className="stroke-[#A1A1AA] dark:stroke-[#6E7681]"
            strokeWidth="1.3"
            strokeDasharray="3 3"
            strokeLinejoin="round"
            points={grexiePolyline}
          />
          <polyline
            fill="none"
            className="stroke-[#4E2A9E] dark:stroke-[#C4B5FD]"
            strokeWidth="1.75"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={daoPolyline}
          />
          {daoCoords
            .filter((_, i) => i % 2 === 0)
            .map((c, idx) => (
              <circle
                key={idx}
                cx={c.x}
                cy={c.y}
                r="2.2"
                className="fill-[#111113] dark:fill-[#F4F4F5]"
              />
            ))}
        </svg>
      </div>
      <div className="flex items-center justify-between font-mono text-[10.5px] text-[#71717A]">
        <span>Y0: 2.79M DAO / 350K Dev</span>
        <span>Y10: 15.35M / 8.0M</span>
        <span>Y20: 27.9M FORT</span>
      </div>
    </div>
  );
};

export const OverviewPage: React.FC<{ snapshot: DaoStateSnapshot }> = ({ snapshot }) => {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const net = NETWORKS[snapshot.chainId];
  const genesisContracts = GENESIS_CONTRACTS_BY_CHAIN[snapshot.chainId];

  const totalPoolAvail = ([1, 2, 3, 4] as PoolId[]).reduce(
    (acc, id) => acc + snapshot.pools[id].available,
    0n
  );
  const totalPoolUnclaimed = ([1, 2, 3, 4] as PoolId[]).reduce(
    (acc, id) => acc + snapshot.pools[id].unclaimedVesting,
    0n
  );
  const totalPoolAlloc = ([1, 2, 3, 4] as PoolId[]).reduce(
    (acc, id) => acc + snapshot.pools[id].allocated,
    0n
  );
  const totalPoolClaimed = ([1, 2, 3, 4] as PoolId[]).reduce(
    (acc, id) => acc + snapshot.pools[id].claimed,
    0n
  );
  const totalVestedDao = ([1, 2, 3, 4] as PoolId[]).reduce(
    (acc, id) => acc + snapshot.pools[id].totalVested,
    0n
  );

  const pendingBootstrapCount = (snapshot.bootstrapActions ?? []).filter(
    (a) => a.state === 1 && a.alive
  ).length;

  const handleHeroSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.trim();
    if (!q) {
      navigate("/proposals");
      return;
    }
    if (q.toLowerCase().startsWith("fort1")) {
      window.open(`${net.explorerUrl}/contract/${q}`, "_blank", "noopener,noreferrer");
      return;
    }
    if (/^#?\d+$/.test(q)) {
      const id = q.replace(/^#/, "");
      navigate(`/proposals?id=${id}`);
      return;
    }
    navigate(`/proposals?q=${encodeURIComponent(q)}`);
  };

  const supply = snapshot.supplySnapshot;
  // Vested circulating supply = total actually vested treasury funds (released + claimable) minus burns.
  const vestedCirculating = supply
    ? (() => {
        const gross =
          supply.ecosystemEmitted +
          supply.communityEmitted +
          supply.securityEmitted +
          supply.sponsoredEmitted +
          supply.grexieEmitted +
          totalPoolUnclaimed +
          (snapshot.bugBountyUnclaimedVesting ?? 0n) +
          (snapshot.grexieUnclaimedVesting ?? 0n);
        return gross > supply.totalBaseFeeBurned ? gross - supply.totalBaseFeeBurned : 0n;
      })()
    : null;

  const grantsTitle = net.name.toLowerCase().startsWith("fortitude")
    ? `${net.name} Grants DAO`
    : `Fortitude ${net.name} Grants DAO`;

  return (
    <div>
      {/* Clean Warm-Stone Editorial Hero Band */}
      <section className="border-b border-[#E5E5E0] bg-[#F7F7F5] py-10 dark:border-[#262932] dark:bg-[#13151A]">
        <div className="fs-container">
          <div className="max-w-[740px]">
            <div className="mb-1.5 text-[12.5px] font-semibold text-[#71717A] dark:text-[#9CA3AF]">
              FIP-116 / FIP-119 / FIP-120 Governance (Chain {net.chainId}, Protocol V
              {snapshot.protocolVersion}, v0.9.5)
            </div>
            <h1 className="mb-2 text-[26px] font-bold tracking-[-0.03em] text-[#111113] sm:text-[32px] dark:text-white">
              {grantsTitle}
            </h1>
            <p className="mb-5 text-[14.5px] leading-relaxed text-[#52525B] dark:text-[#A1A1AA]">
              27.9M FORT allocated across four ring-fenced 20-year linear vesting pools for
              ecosystem development, community adoption, security audits &amp; research (70% of
              Role 3), and sponsored transactions—while 2.1M FORT (30% of Role 3) funds the
              confidential Bug Bounty program directly at consensus.
            </p>

            <form
              onSubmit={handleHeroSearch}
              className="flex h-[46px] items-center rounded-lg border border-[#D4D4CE] bg-white p-1 focus-within:border-[#111113] dark:border-[#2E323D] dark:bg-[#15171C] dark:focus-within:border-[#A1A1AA]"
            >
              <div className="flex items-center pl-2.5 text-[#71717A]">
                <Search className="h-4 w-4" />
              </div>
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search grant proposals by ID, title, applicant, or paste a fort1... contract address"
                className="w-full bg-transparent px-3 text-[13.5px] text-[#111113] placeholder:text-[#A1A1AA] focus:outline-none dark:text-[#F4F4F5] dark:placeholder:text-[#71717A]"
              />
              <button
                type="submit"
                className="h-[36px] shrink-0 rounded-md bg-[#111113] px-4 text-[12.5px] font-semibold text-white transition-colors hover:bg-[#27272A] dark:bg-[#F4F4F5] dark:text-[#111113] dark:hover:bg-[#E4E4E7]"
              >
                Search
              </button>
            </form>

            <div className="mt-3.5 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[13px]">
              <Link to="/apply" className="fs-link inline-flex items-center gap-1.5 font-semibold">
                <FilePlus2 className="h-3.5 w-3.5" /> Submit Grant Application
              </Link>
              <Link
                to="/proposals"
                className="text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Vote &amp; Upgrades
              </Link>
              <Link
                to="/proposals?tab=bootstrap"
                className="text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Bootstrap Actions
                {pendingBootstrapCount > 0 ? ` (${pendingBootstrapCount} pending)` : ""}
              </Link>
              <Link
                to="/sponsored"
                className="text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Sponsored Tx Registry
              </Link>
              <Link
                to="/reputation"
                className="text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Register Profile
              </Link>
              <a
                href={BUG_BOUNTY_PORTAL_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-semibold text-[#B45309] hover:underline dark:text-[#FBBF24]"
              >
                Bug Bounty Portal <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* Main Content Container */}
      <div className="fs-container space-y-6 py-6">
        {/* Unified 3-Column Overview Panel */}
        <section className="overflow-hidden rounded-xl border border-[#E5E5E0] bg-white dark:border-[#262932] dark:bg-[#15171C]">
          <div className="grid grid-cols-1 divide-y divide-[#E5E5E0] lg:grid-cols-3 lg:divide-x lg:divide-y-0 dark:divide-[#262932]">
            {/* Column 1: DAO Vested Treasury + Vested Circulating Supply */}
            <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <Coins className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">DAO Vested Treasury</div>
                    <div className="mt-0.5 flex items-baseline gap-1.5">
                      <span className="font-mono text-[15px] font-semibold tabular-nums text-[#111113] dark:text-white">
                        {formatFort(totalVestedDao, 2)}
                      </span>
                      <span className="text-[12px] text-[#71717A]">/ 27.9M FORT</span>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Available</div>
                  <div className="mt-0.5 font-mono text-[12.5px] font-medium text-[#157347] dark:text-[#6EE7B7]">
                    {formatCompactFort(totalPoolAvail)} FORT
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <ShieldCheck className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Vested Circulating Supply</div>
                    <a
                      href={`${net.explorerUrl}/supply`}
                      target="_blank"
                      rel="noreferrer"
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                    >
                      {vestedCirculating !== null
                        ? `${formatCompactFort(vestedCirculating)} / 100M`
                        : "100M max"}
                    </a>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Contract Custody</div>
                  <div className="mt-0.5 font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                    {supply ? `${formatCompactFort(supply.totalContractCustody)} FORT` : "-"}
                  </div>
                </div>
              </div>
            </div>

            {/* Column 2: Proposals & Governance */}
            <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <FileText className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Grant &amp; Gov Proposals</div>
                    <Link
                      to="/proposals"
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                    >
                      {snapshot.totalProposalCount || snapshot.proposals.length} On-Chain
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Allocated / Claimed</div>
                  <div className="mt-0.5 font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                    {formatCompactFort(totalPoolAlloc)} / {formatCompactFort(totalPoolClaimed)}
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 p-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                    <Users className="h-[18px] w-[18px]" />
                  </div>
                  <div>
                    <div className="fs-label">Reputation Power</div>
                    <Link
                      to="/reputation"
                      className="mt-0.5 block font-mono text-[15px] font-semibold tabular-nums text-[#111113] hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                    >
                      {snapshot.totalActiveVotingPower.toLocaleString()} (
                      {snapshot.participants.length} reg)
                    </Link>
                  </div>
                </div>
                <div className="text-right">
                  <div className="fs-label">Quorum / Approval</div>
                  <div className="mt-0.5 font-mono text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                    {(snapshot.quorumBps / 100).toFixed(0)}% / &gt;
                    {(snapshot.approvalBps / 100).toFixed(0)}%
                  </div>
                </div>
              </div>
            </div>

            {/* Column 3: Vesting Trajectory */}
            <TreasuryVestingChart />
          </div>
        </section>

        {/* Live DAO Custody Accounting, Bond Escrow & Upgrade Proxy Status Strip */}
        {(snapshot.custodyAccounting || snapshot.proxyStatus) && (
          <section className="fs-card overflow-hidden">
            <div className="grid grid-cols-2 divide-x divide-y divide-[#E5E5E0] lg:grid-cols-5 lg:divide-y-0 dark:divide-[#20242C]">
              <div className="p-3.5">
                <div className="fs-label">DAO Custody Total</div>
                <div className="mt-1 font-mono text-[13.5px] font-semibold tabular-nums text-[#111113] dark:text-white">
                  {snapshot.custodyAccounting
                    ? `${formatFort(snapshot.custodyAccounting.totalCustody, 2)} FORT`
                    : "—"}
                </div>
                <div className="mt-0.5 text-[11px] text-[#71717A]">
                  FIP-115 host custody balance
                </div>
              </div>
              <div className="p-3.5">
                <div className="fs-label">Grant Escrow</div>
                <div className="mt-1 font-mono text-[13.5px] font-semibold tabular-nums text-[#111113] dark:text-white">
                  {snapshot.custodyAccounting
                    ? `${formatFort(snapshot.custodyAccounting.grantEscrow, 2)} FORT`
                    : "—"}
                </div>
                <div className="mt-0.5 text-[11px] text-[#71717A]">
                  Awarded unclaimed principal
                </div>
              </div>
              <div className="p-3.5">
                <div className="fs-label">Challenger Bond Escrow</div>
                <div className="mt-1 font-mono text-[13.5px] font-semibold tabular-nums text-[#D97706] dark:text-[#FBBF24]">
                  {formatFort(
                    snapshot.bondEscrow ?? snapshot.custodyAccounting?.bondEscrow ?? 0n,
                    2
                  )}{" "}
                  FORT
                </div>
                <div className="mt-0.5 text-[11px] text-[#71717A]">
                  Ring-fenced milestone bonds (G4)
                </div>
              </div>
              <div className="p-3.5">
                <div className="fs-label">Bootstrap Actions (G1)</div>
                <div className="mt-1 flex items-center gap-2">
                  <Link
                    to="/proposals?tab=bootstrap"
                    className="fs-link font-mono text-[13.5px] font-semibold tabular-nums"
                  >
                    {snapshot.bootstrapActionCount ?? 0} total ({pendingBootstrapCount} live)
                  </Link>
                </div>
                <div className="mt-0.5 text-[11px] text-[#71717A]">
                  {snapshot.bootstrapRetired || !snapshot.bootstrapMode
                    ? "Bootstrap retired"
                    : "7d timelock · >1/3 public veto"}
                </div>
              </div>
              <div className="col-span-2 p-3.5 lg:col-span-1">
                <div className="fs-label">Upgrade Proxy (FIP-1967)</div>
                <div className="mt-1 flex items-center gap-1.5">
                  {snapshot.proxyStatus?.isFrozen ? (
                    <span className="fs-pill-red">Permanently Frozen</span>
                  ) : snapshot.proxyStatus?.pendingImplementation ? (
                    <span className="fs-pill-amber">Upgrade Timelocked</span>
                  ) : (
                    <span className="fs-pill-certified">
                      {snapshot.chainId === 4134 ? "30d Timelock" : "1h Maranaia"}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                  {snapshot.proxyStatus?.implementation
                    ? `Impl ${shortHex(snapshot.proxyStatus.implementation, 8, 5)}`
                    : "Direct / Proxy"}
                </div>
              </div>
            </div>
          </section>
        )}

        {/* Monetary Policy Allocation Strip (v0.9.5 FIP-101 / FIP-116 / FIP-119 / FIP-120) */}
        <section className="fs-card px-4 py-4">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
            <span className="font-semibold text-[#111113] dark:text-white">
              Monetary Policy Allocation (100,000,000 FORT Maximum Lifetime Supply)
            </span>
            <span className="font-mono text-[11.5px] text-[#71717A]">
              3,850,000 FORT Block-0 float across 10 accounts / 5 custody pools · zero admin minting
            </span>
          </div>
          <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-[#ECECE7] dark:bg-[#22252E]">
            <div
              style={{ width: "60%" }}
              className="bg-[#111113] dark:bg-[#E4E4E7]"
              title="60% Permissionless Network Rewards (60M FORT)"
            />
            <div
              style={{ width: "15%" }}
              className="bg-[#4E2A9E]"
              title="15% Pool 1: Ecosystem Development (15M FORT, 20y)"
            />
            <div
              style={{ width: "6%" }}
              className="bg-[#7C5AC2]"
              title="6% Pool 2: Community Adoption (6M FORT, 20y)"
            />
            <div
              style={{ width: "4.9%" }}
              className="bg-[#B45309]"
              title="4.9% Pool 3: Security Audits & Research — 70% of Role 3 (4.9M FORT, 20y)"
            />
            <div
              style={{ width: "2.1%" }}
              className="bg-[#DC2626]"
              title="2.1% Bug Bounty Program — 30% of Role 3 via FortitudeBugBountyProxy (2.1M FORT, 20y)"
            />
            <div
              style={{ width: "2%" }}
              className="bg-[#157347]"
              title="2% Pool 4: Sponsored Transaction Pool (2M FORT, 20y)"
            />
            <div
              style={{ width: "8%" }}
              className="bg-[#71717A] dark:bg-[#6E7681]"
              title="8.0% Grexie Dev Treasury (8M FORT: 350K Block-0 + 7.65M 10y linear)"
            />
            <div
              style={{ width: "0.5%" }}
              className="bg-[#0891B2]"
              title="0.5% Grexie Genesis Liquidity Pool (500K FORT, FIP-119, Block-0)"
            />
            <div
              style={{ width: "0.5%" }}
              className="bg-[#9333EA]"
              title="0.5% Grexie Advisory Pool (500K FORT, 4y linear, 30d Mainnet / 0d Maranaia cliff)"
            />
            <div
              style={{ width: "1%" }}
              className="bg-[#A1A1AA] dark:bg-[#52525B]"
              title="1.0% Grexie Investor Pool (1M FORT, 180d linear, 30d Mainnet / 0d Maranaia cliff)"
            />
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#111113] dark:bg-[#E4E4E7]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">60%</strong> Network Rewards
              (60M)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#4E2A9E]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">15%</strong> Ecosystem (15M,
              20y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#7C5AC2]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">6%</strong> Community (6M, 20y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#B45309]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">4.9%</strong> Security Audits
              (4.9M, 20y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#DC2626]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">2.1%</strong> Bug Bounty
              (2.1M, 20y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#157347]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">2%</strong> Sponsored Tx (2M,
              20y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#71717A] dark:bg-[#6E7681]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">8%</strong> Grexie Dev (8M:
              350K + 10y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#0891B2]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">0.5%</strong> Liquidity Pool
              (500K, FIP-119)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#9333EA]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">0.5%</strong> Advisory (500K,
              4y)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#A1A1AA] dark:bg-[#52525B]" />
              <strong className="text-[#111113] dark:text-[#F4F4F5]">1%</strong> Investor (1M, 180d)
            </span>
          </div>
        </section>

        {/* Dedicated Confidential Bug Bounty Callout (FIP-120 — Zero Exploit Intake in Public DAO) */}
        <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[#F5D08A] bg-[#FFFBEB] px-5 py-4 dark:border-[#4D3B18] dark:bg-[#231B0B]">
          <div className="max-w-3xl space-y-1">
            <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              <span>
                Responsible Vulnerability Disclosures — Dedicated 2.1M FORT Bug Bounty Program
                (FIP-120)
              </span>
            </div>
            <p className="text-[12.5px] leading-relaxed text-[#78350F] dark:text-[#FDE68A]/90">
              <strong>Do NOT submit security vulnerabilities or exploit proofs to the public Grants DAO.</strong>{" "}
              30% of Role 3 (<strong>2,100,000 FORT</strong> lifetime · <strong>210,000 FORT</strong>{" "}
              Block-0 · <strong>94,500 FORT/yr</strong>) routes directly at consensus to{" "}
              <code className="font-mono">FortitudeBugBountyProxy</code>, while Pool 3 here funds
              public security audits &amp; research (70% · <strong>4,900,000 FORT</strong>). DAO
              voters may also propose voluntary one-way bounty top-ups (
              <code className="font-mono">proposeBountyTopUp</code>).
            </p>
          </div>
          <a
            href={BUG_BOUNTY_PORTAL_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="fs-btn-primary shrink-0"
          >
            Report Vulnerability at bounty.fortitude.grexie.com{" "}
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </section>

        {/* Dual-Column Live Feed: Ring-Fenced DAO Pools | Latest Grant Proposals */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Ring-Fenced 20-Year DAO Pools
              </h2>
              <span className="font-mono text-[11.5px] text-[#71717A]">
                Zero cross-pool transfers
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              {DAO_POOLS.map((pool) => {
                const acct = snapshot.pools[pool.id];
                const capUsedPct =
                  acct.quarterlyCap > 0n
                    ? Math.min(100, Number((acct.quarterSpent * 100n) / acct.quarterlyCap))
                    : 0;
                return (
                  <div
                    key={pool.id}
                    className="grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#FAFAF8] dark:hover:bg-[#191C22]"
                  >
                    <div className="col-span-7 flex items-center gap-3">
                      <div className="hidden h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#52525B] sm:flex dark:bg-[#1E2129] dark:text-[#9CA3AF]">
                        {pool.id === 4 ? (
                          <Fuel className="h-4 w-4 text-[#157347] dark:text-[#6EE7B7]" />
                        ) : (
                          <Layers className="h-4 w-4" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <Link
                          to={pool.id === 4 ? "/sponsored" : `/apply?pool=${pool.id}`}
                          className="fs-link block truncate font-medium"
                        >
                          Pool {pool.id}: {pool.name}
                        </Link>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-[#71717A]">
                          <span>
                            {pool.sharePct}% (
                            {(pool.capFort / 1_000_000).toFixed(
                              pool.capFort % 1_000_000 === 0 ? 0 : 1
                            )}
                            M cap)
                          </span>
                          <span>90d cap {formatCompactFort(acct.quarterlyCap)}</span>
                        </div>
                        <div className="mt-1.5 h-1 w-36 overflow-hidden rounded-full bg-[#ECECE7] dark:bg-[#22252E]">
                          <div
                            style={{ width: `${capUsedPct}%`, backgroundColor: pool.accent }}
                            className="h-full rounded-full"
                          />
                        </div>
                      </div>
                    </div>

                    <div className="col-span-5 text-right">
                      <div
                        className="fs-badge-value tabular-nums"
                        title={`In DAO custody: ${formatFort(acct.inContractAvailable, 2)} FORT · Auto-claimable on next proposal: ${formatFort(acct.unclaimedVesting, 2)} FORT`}
                      >
                        {formatFort(acct.available, 2)} FORT
                      </div>
                      <div className="mt-1 text-[11.5px] text-[#71717A]">
                        {pool.nonExtractable ? (
                          <Link to="/sponsored" className="fs-link font-medium">
                            View registry
                          </Link>
                        ) : (
                          <Link to={`/apply?pool=${pool.id}`} className="fs-link font-medium">
                            Apply ({formatCompactFort(acct.allocated)} alloc)
                          </Link>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            <Link
              to="/apply"
              className="flex items-center justify-center gap-1.5 border-t border-[#E5E5E0] bg-[#F7F7F5] py-3 text-[12px] font-semibold text-[#52525B] transition-colors hover:text-[#111113] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA] dark:hover:text-white"
            >
              Submit a grant proposal <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="fs-card flex flex-col overflow-hidden">
            <div className="fs-card-header">
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Latest Proposals &amp; Governance Actions
              </h2>
              <span className="font-mono text-[11.5px] text-[#71717A]">
                Shielded Honeypot payouts
              </span>
            </div>

            <div className="flex-1 divide-y divide-[#ECECE7] dark:divide-[#20232B]">
              {snapshot.proposals.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center px-6 py-10 text-center">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[#F7F7F5] text-[#71717A] dark:bg-[#1E2129]">
                    <Lock className="h-4 w-4" />
                  </div>
                  <div className="mt-3 text-[14px] font-semibold text-[#111113] dark:text-white">
                    All 4 DAO pools are open on {net.name}
                  </div>
                  <p className="mt-1 max-w-sm text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                    <strong className="font-mono text-[#111113] dark:text-[#F4F4F5]">
                      {formatFort(totalPoolAvail, 2)} FORT
                    </strong>{" "}
                    is vested and ready for community grant applications (unclaimed vesting is
                    pulled automatically whenever a proposal is processed). Connect Honeypot,
                    register your <code className="font-mono">forts3:</code> profile, and submit
                    Proposal #1.
                  </p>
                  <div className="mt-4 flex flex-wrap justify-center gap-2">
                    <Link to="/reputation" className="fs-btn-secondary">
                      1. Register Profile
                    </Link>
                    <Link to="/apply" className="fs-btn-primary">
                      2. Propose Grant #1
                    </Link>
                  </div>
                </div>
              ) : (
                snapshot.proposals.slice(0, 5).map((p) => (
                  <Link
                    key={p.id}
                    to={`/proposals?id=${p.id}`}
                    className="grid grid-cols-12 items-center gap-2 px-4 py-3 text-[13px] transition-colors hover:bg-[#FAFAF8] dark:hover:bg-[#191C22]"
                  >
                    <div className="col-span-8 flex items-center gap-3">
                      <div className="hidden h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F7F7F5] font-mono text-[12px] font-semibold text-[#52525B] sm:flex dark:bg-[#1E2129] dark:text-[#A1A1AA]">
                        #{p.id}
                      </div>
                      <div className="min-w-0">
                        <div className="truncate font-medium text-[#111113] dark:text-[#F4F4F5]">
                          {p.title}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[#71717A]">
                          <PoolBadge poolId={p.poolId} govKindHint={p.govKindHint} />
                          <StatusPill
                            status={p.status}
                            poolId={p.poolId}
                            isExpired={p.isExpired}
                          />
                          {p.poolId !== 0 && (
                            <span className="font-mono">
                              {p.poolId === 4
                                ? `${Math.max(1, Math.round(p.vestingDurationMs / 86_400_000) || 90)}d window`
                                : `${(p.upfrontBps / 100).toFixed(0)}% / ${Math.round(p.vestingDurationMs / 86_400_000)}d`}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="col-span-4 text-right">
                      <div className="fs-badge-value tabular-nums">
                        {p.poolId === 0
                          ? p.govKindHint === "bounty_top_up"
                            ? `${formatCompactFort(p.requestedAmount)} FORT`
                            : p.govKindHint === "freeze"
                              ? "Freeze"
                              : p.govKindHint === "upgrade"
                                ? "Upgrade"
                                : "Gov"
                          : `${formatCompactFort(p.requestedAmount)} FORT`}
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-[#71717A]">
                        {p.status >= 3 && p.voterCount === 0 && p.yesWeight === 0n
                          ? "Bootstrap approved"
                          : `${p.voterCount} voters, ${p.yesWeight.toLocaleString()} YES`}
                      </div>
                    </div>
                  </Link>
                ))
              )}
            </div>

            <Link
              to="/proposals"
              className="flex items-center justify-center gap-1.5 border-t border-[#E5E5E0] bg-[#F7F7F5] py-3 text-[12px] font-semibold text-[#52525B] transition-colors hover:text-[#111113] dark:border-[#262932] dark:bg-[#191C22] dark:text-[#A1A1AA] dark:hover:text-white"
            >
              View all proposals <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </section>

        {/* Immutable Genesis Contracts Table */}
        <section className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <div className="flex items-center gap-2">
              <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Immutable Genesis Monetary Policy Contracts
              </h2>
              <span className="font-mono text-[11.5px] text-[#71717A]">
                ({genesisContracts.length} contracts · 10 genesis accounts / 5 custody pools, Block
                #0)
              </span>
            </div>
            <a
              href={`${net.explorerUrl}/supply`}
              target="_blank"
              rel="noreferrer"
              className="fs-link inline-flex items-center gap-1 text-[12.5px] font-medium"
            >
              Verify FIP-104 Supply on Fortscan <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>

          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Contract</th>
                  <th>Address</th>
                  <th>Standard</th>
                  <th>Allocation</th>
                  <th>Schedule</th>
                  <th className="text-right">Vested / Custody</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {genesisContracts.map((c) => {
                  const liveVal =
                    c.id === "pool1"
                      ? snapshot.pools[1].totalVested
                      : c.id === "pool2"
                        ? snapshot.pools[2].totalVested
                        : c.id === "pool3"
                          ? snapshot.pools[3].totalVested
                          : c.id === "bug_bounty"
                            ? snapshot.bugBountyTotalVested
                            : c.id === "pool4"
                              ? snapshot.pools[4].totalVested
                              : c.id === "grexie" && supply
                              ? (() => {
                                  const role0Emitted =
                                    supply.grexieEmitted >= GREXIE_POOLS_PRINCIPAL_WEI
                                      ? supply.grexieEmitted - GREXIE_POOLS_PRINCIPAL_WEI
                                      : supply.grexieEmitted;
                                  return role0Emitted + (snapshot.grexieUnclaimedVesting ?? 0n);
                                })()
                              : c.principalFort !== undefined
                                ? c.principalFort
                                : c.supplyKey && supply
                                  ? supply[c.supplyKey]
                                  : undefined;
                  return (
                    <tr key={c.id}>
                      <td className="whitespace-nowrap">
                        <div className="font-medium text-[#111113] dark:text-[#F4F4F5]">
                          {c.name}
                        </div>
                        <div className="text-[11.5px] text-[#71717A]">{c.roleLabel}</div>
                      </td>
                      <td className="whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <a
                            href={`${net.explorerUrl}/contract/${c.address}`}
                            target="_blank"
                            rel="noreferrer"
                            className="fs-link font-mono text-[12.5px]"
                          >
                            {shortHex(c.address, 12, 6)}
                          </a>
                          <CopyButton value={c.address} label={`Copy ${c.name} address`} />
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        <span
                          className={
                            c.id === "dao" || c.id === "pool4" || c.id === "liquidity"
                              ? "fs-pill-shielded"
                              : "fs-pill-certified"
                          }
                        >
                          {c.standard}
                        </span>
                      </td>
                      <td className="whitespace-nowrap font-mono text-[12.5px] tabular-nums">
                        {c.allocationLabel}
                      </td>
                      <td className="whitespace-nowrap text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                        {c.scheduleLabel}
                      </td>
                      <td className="whitespace-nowrap text-right font-mono text-[12.5px] font-medium tabular-nums">
                        {liveVal !== undefined ? `${formatFort(liveVal, 2)} FORT` : "-"}
                      </td>
                      <td className="whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[#157347] dark:text-[#6EE7B7]">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Genesis
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        {/* Vesting Schedule Reference Table (Exact v0.9.5 FIP-101 / FIP-119 / FIP-120 Split) */}
        <section className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
              FIP-101 / FIP-119 / FIP-120 Vesting Schedule (20-Year DAO &amp; Bug Bounty vs.
              10-Year Grexie Dev)
            </h2>
            <span className="font-mono text-[11.5px] text-[#71717A]">
              3,850,000 FORT Block-0 float · linear accrual
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="fs-table">
              <thead>
                <tr>
                  <th>Milestone</th>
                  <th className="text-right">DAO Total (27.9M, 20y)</th>
                  <th className="text-right">Pool 1 (15M)</th>
                  <th className="text-right">Pool 2 (6M)</th>
                  <th className="text-right">Pool 3 Audits (4.9M)</th>
                  <th className="text-right">Bug Bounty (2.1M)</th>
                  <th className="text-right">Pool 4 (2M)</th>
                  <th className="text-right">Grexie Dev (8M, 10y)</th>
                </tr>
              </thead>
              <tbody className="font-mono tabular-nums">
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Block-0 Genesis Unlock
                  </td>
                  <td className="text-right font-semibold">2,790,000 FORT</td>
                  <td className="text-right">1,500,000</td>
                  <td className="text-right">600,000</td>
                  <td className="text-right">490,000</td>
                  <td className="text-right">210,000</td>
                  <td className="text-right">200,000</td>
                  <td className="text-right">350,000</td>
                </tr>
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Annual Linear Accrual
                  </td>
                  <td className="text-right font-semibold">1,255,500 / yr</td>
                  <td className="text-right">675,000 / yr</td>
                  <td className="text-right">270,000 / yr</td>
                  <td className="text-right">220,500 / yr</td>
                  <td className="text-right">94,500 / yr</td>
                  <td className="text-right">90,000 / yr</td>
                  <td className="text-right">765,000 / yr</td>
                </tr>
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Monthly Equivalent
                  </td>
                  <td className="text-right font-semibold">104,625 / mo</td>
                  <td className="text-right">56,250 / mo</td>
                  <td className="text-right">22,500 / mo</td>
                  <td className="text-right">18,375 / mo</td>
                  <td className="text-right">7,875 / mo</td>
                  <td className="text-right">7,500 / mo</td>
                  <td className="text-right">63,750 / mo</td>
                </tr>
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Cumulative After 5 Years
                  </td>
                  <td className="text-right font-semibold">9,067,500 FORT</td>
                  <td className="text-right">4,875,000</td>
                  <td className="text-right">1,950,000</td>
                  <td className="text-right">1,592,500</td>
                  <td className="text-right">682,500</td>
                  <td className="text-right">650,000</td>
                  <td className="text-right">4,175,000</td>
                </tr>
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Cumulative After 10 Years
                  </td>
                  <td className="text-right font-semibold">15,345,000 FORT</td>
                  <td className="text-right">8,250,000</td>
                  <td className="text-right">3,300,000</td>
                  <td className="text-right">2,695,000</td>
                  <td className="text-right">1,155,000</td>
                  <td className="text-right">1,100,000</td>
                  <td className="text-right text-[#157347] dark:text-[#6EE7B7]">8,000,000</td>
                </tr>
                <tr>
                  <td className="font-sans font-medium text-[#111113] dark:text-[#F4F4F5]">
                    Cumulative After 20 Years
                  </td>
                  <td className="text-right font-semibold text-[#157347] dark:text-[#6EE7B7]">
                    27,900,000 FORT
                  </td>
                  <td className="text-right">15,000,000</td>
                  <td className="text-right">6,000,000</td>
                  <td className="text-right">4,900,000</td>
                  <td className="text-right">2,100,000</td>
                  <td className="text-right">2,000,000</td>
                  <td className="text-right">8,000,000</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div className="grid grid-cols-1 gap-3 border-t border-[#E5E5E0] bg-[#FAFAF8] px-4 py-3 text-[12px] sm:grid-cols-3 dark:border-[#20242C] dark:bg-[#111317]">
            <div>
              <div className="font-semibold text-[#111113] dark:text-white">
                Genesis Liquidity Pool (FIP-119) — 500,000 FORT
              </div>
              <div className="mt-0.5 text-[#52525B] dark:text-[#9CA3AF]">
                Block-0 FIP-115 custody; every outflow requires mandatory 4-field commit-pinned
                public disclosure.
              </div>
            </div>
            <div>
              <div className="font-semibold text-[#111113] dark:text-white">
                Advisory Pool — 500,000 FORT
              </div>
              <div className="mt-0.5 text-[#52525B] dark:text-[#9CA3AF]">
                4-year linear vesting, 30-day Mainnet / 0-day Maranaia cliff (revocable unvested
                only).
              </div>
            </div>
            <div>
              <div className="font-semibold text-[#111113] dark:text-white">
                Investor Pool — 1,000,000 FORT
              </div>
              <div className="mt-0.5 text-[#52525B] dark:text-[#9CA3AF]">
                180-day linear vesting, 30-day Mainnet / 0-day Maranaia cliff (irrevocable once
                added). Total Block-0 float: <strong className="font-mono">3,850,000 FORT</strong>.
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
