import React from "react";
import { ONE_FORT, computeVestedAt, formatFort } from "../codec/fip4";

interface VestingChartProps {
  totalAmountWei: bigint;
  upfrontBps: number;
  cliffDays: number;
  vestingDays: number;
  milestoneCount: number;
  approvedMilestones?: number;
  startTimeMs?: number;
  nowMs?: number;
  claimedAmountWei?: bigint;
  compact?: boolean;
}

/**
 * Deterministic SVG visualizer for per-grant vesting terms (`FIP-116` §5.1):
 * renders upfront unlock, cliff flatline, linear vesting ramp, milestone steps,
 * and (for awarded grants) the live current-time cursor and claimed progress.
 */
export const VestingChart: React.FC<VestingChartProps> = ({
  totalAmountWei,
  upfrontBps,
  cliffDays,
  vestingDays,
  milestoneCount,
  approvedMilestones = milestoneCount,
  startTimeMs,
  nowMs,
  claimedAmountWei = 0n,
  compact = false,
}) => {
  const DAY = 86_400_000;
  const totalDays = Math.max(1, cliffDays + vestingDays);
  const w = 540;
  const h = compact ? 132 : 176;
  const padL = 52;
  const padR = 16;
  const padT = 14;
  const padB = 26;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const baseStart = startTimeMs && startTimeMs > 0 ? startTimeMs : 0;
  const totalNum = Number(totalAmountWei / (ONE_FORT / 100n)) / 100 || 1;

  const xOfDay = (d: number) => padL + (Math.min(Math.max(d, 0), totalDays) / totalDays) * plotW;
  const yOfWei = (wei: bigint) => {
    const val = Number(wei / (ONE_FORT / 100n)) / 100;
    const ratio = Math.min(1, Math.max(0, val / totalNum));
    return padT + plotH * (1 - ratio);
  };

  // Sample time-vesting schedule (ignoring milestone hold so applicant sees full schedule curve)
  const samples = 48;
  const pts: string[] = [];
  for (let i = 0; i <= samples; i++) {
    const d = (totalDays * i) / samples;
    const v = computeVestedAt(
      {
        totalAmount: totalAmountWei,
        upfrontBps,
        startTimeMs: baseStart,
        cliffDurationMs: cliffDays * DAY,
        vestingDurationMs: vestingDays * DAY,
        milestoneCount: 1,
        approvedMilestones: 1,
        claimedAmount: 0n,
      },
      baseStart + Math.round(d * DAY)
    );
    pts.push(`${xOfDay(d).toFixed(1)},${yOfWei(v).toFixed(1)}`);
  }

  const areaPath = `M ${xOfDay(0).toFixed(1)},${(padT + plotH).toFixed(1)} L ${pts.join(" L ")} L ${xOfDay(totalDays).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
  const linePath = `M ${pts.join(" L ")}`;

  // Optional current-time marker
  let nowDay: number | null = null;
  if (startTimeMs && startTimeMs > 0 && nowMs && nowMs >= startTimeMs) {
    nowDay = Math.min(totalDays, (nowMs - startTimeMs) / DAY);
  }

  const upfrontWei = (totalAmountWei * BigInt(upfrontBps)) / 10_000n;
  const milestoneUnlockedWei =
    milestoneCount > 1
      ? (totalAmountWei * BigInt(approvedMilestones)) / BigInt(milestoneCount)
      : totalAmountWei;

  return (
    <div className="w-full">
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="w-full overflow-visible"
        role="img"
        aria-label="Grant vesting curve"
      >
        <defs>
          <linearGradient id="fgVestGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#4E2A9E" stopOpacity="0.24" />
            <stop offset="100%" stopColor="#4E2A9E" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {/* Horizontal grid lines */}
        {[0, 0.5, 1].map((frac) => {
          const y = padT + plotH * (1 - frac);
          const lblWei = (totalAmountWei * BigInt(Math.round(frac * 100))) / 100n;
          return (
            <g key={frac}>
              <line
                x1={padL}
                x2={w - padR}
                y1={y}
                y2={y}
                stroke="currentColor"
                className="text-slate-200 dark:text-slate-800"
                strokeDasharray={frac === 0 ? undefined : "3 3"}
              />
              <text
                x={padL - 6}
                y={y + 3.5}
                textAnchor="end"
                className="fill-slate-400 text-[10px] font-mono"
              >
                {formatFort(lblWei, 0)}
              </text>
            </g>
          );
        })}

        {/* Cliff marker */}
        {cliffDays > 0 && (
          <g>
            <line
              x1={xOfDay(cliffDays)}
              x2={xOfDay(cliffDays)}
              y1={padT}
              y2={padT + plotH}
              stroke="#D97706"
              strokeDasharray="4 3"
              strokeWidth="1.25"
            />
            <text
              x={xOfDay(cliffDays) + 4}
              y={padT + 10}
              className="fill-amber-600 dark:fill-amber-400 text-[9.5px] font-medium"
            >
              Cliff ({cliffDays}d)
            </text>
          </g>
        )}

        {/* Approved milestone ceiling when awarded & gated */}
        {startTimeMs && milestoneCount > 1 && approvedMilestones < milestoneCount ? (
          <g>
            <line
              x1={padL}
              x2={w - padR}
              y1={yOfWei(milestoneUnlockedWei > upfrontWei ? milestoneUnlockedWei : upfrontWei)}
              y2={yOfWei(milestoneUnlockedWei > upfrontWei ? milestoneUnlockedWei : upfrontWei)}
              stroke="#059669"
              strokeDasharray="5 3"
              strokeWidth="1.25"
            />
            <text
              x={w - padR - 2}
              y={yOfWei(milestoneUnlockedWei > upfrontWei ? milestoneUnlockedWei : upfrontWei) - 4}
              textAnchor="end"
              className="fill-emerald-600 dark:fill-emerald-400 text-[9.5px] font-medium"
            >
              Milestone cap ({approvedMilestones}/{milestoneCount})
            </text>
          </g>
        ) : null}

        {/* Area & linear vesting path */}
        <path d={areaPath} fill="url(#fgVestGrad)" />
        <path d={linePath} fill="none" stroke="#4E2A9E" strokeWidth="2.25" />

        {/* Upfront dot */}
        <circle cx={xOfDay(0)} cy={yOfWei(upfrontWei)} r="3.5" fill="#4E2A9E" />

        {/* Live current-time cursor */}
        {nowDay !== null && (
          <g>
            <line
              x1={xOfDay(nowDay)}
              x2={xOfDay(nowDay)}
              y1={padT}
              y2={padT + plotH}
              stroke="#10B981"
              strokeWidth="1.5"
            />
            <circle cx={xOfDay(nowDay)} cy={yOfWei(claimedAmountWei)} r="4" fill="#10B981" />
            <text
              x={Math.min(w - padR - 4, xOfDay(nowDay) + 5)}
              y={padT + plotH - 6}
              className="fill-emerald-600 dark:fill-emerald-400 text-[9.5px] font-semibold"
            >
              Today ({Math.floor(nowDay)}d)
            </text>
          </g>
        )}

        {/* X axis labels */}
        <text x={padL} y={h - 6} className="fill-slate-400 text-[10px] font-mono">
          Day 0 ({(upfrontBps / 100).toFixed(0)}%)
        </text>
        <text
          x={w - padR}
          y={h - 6}
          textAnchor="end"
          className="fill-slate-400 text-[10px] font-mono"
        >
          Day {totalDays} (100%, {milestoneCount} ms)
        </text>
      </svg>
    </div>
  );
};
