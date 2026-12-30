import { describe, expect, it } from "vitest";
import {
  advanceSnapshotVestingOnBlock,
  buildEmptySnapshot,
  computeFip101Vested,
} from "./daoClient";
import type { DaoStateSnapshot, PoolId } from "./types";

const FORT = 10n ** 18n;
const TERM_10Y_MS = 315_360_000_000;
const TERM_20Y_MS = 630_720_000_000;

describe("FIP-101 live WebSocket vesting updates", () => {
  it("matches exact integer multi-horizon schedule for Grexie (10y) and DAO Pools 1..4 (20y)", () => {
    const g = 1_798_484_400_000;
    expect(computeFip101Vested(0, g, g - 1)).toBe(0n);
    expect(computeFip101Vested(0, g, g)).toBe(1_000_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_10Y_MS / 2)).toBe(5_500_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_10Y_MS)).toBe(10_000_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_20Y_MS)).toBe(10_000_000n * FORT);

    expect(computeFip101Vested(1, g, g)).toBe(1_500_000n * FORT);
    expect(computeFip101Vested(2, g, g)).toBe(600_000n * FORT);
    expect(computeFip101Vested(3, g, g)).toBe(700_000n * FORT);
    expect(computeFip101Vested(4, g, g)).toBe(200_000n * FORT);

    const daoAt = (t: number) =>
      ([1, 2, 3, 4] as const).reduce((acc, r) => acc + computeFip101Vested(r, g, t), 0n);
    expect(daoAt(g)).toBe(3_000_000n * FORT);
    expect(daoAt(g + TERM_20Y_MS / 2)).toBe(16_500_000n * FORT);
    expect(daoAt(g + TERM_20Y_MS)).toBe(30_000_000n * FORT);
  });

  it("advances Pools 1..4 and Grexie unclaimed/available/totalVested on new WS blocks while preserving custody/allocated/claimed", () => {
    const g = 1_798_484_400_000;
    const t1 = g + 100_000;
    const t2 = g + 160_000; // +60s later on new block
    const base = buildEmptySnapshot(4314, 10, t1, 16, 4, 4, 3);
    const p1Released = 500_000n * FORT;
    const p1InContract = 300_000n * FORT;
    const p1Allocated = 150_000n * FORT;
    const p1Claimed = 50_000n * FORT;
    const p1UnclaimedT1 = computeFip101Vested(1, g, t1) - p1Released;
    const gReleased = 1_000_000n * FORT;
    const gUnclaimedT1 = computeFip101Vested(0, g, t1) - gReleased;

    const snap: DaoStateSnapshot = {
      ...base,
      isLive: true,
      vestingGenesisMs: g,
      grexieUnclaimedVesting: gUnclaimedT1,
      grexieVestingReleased: gReleased,
      pools: {
        1: {
          poolId: 1,
          inContractAvailable: p1InContract,
          unclaimedVesting: p1UnclaimedT1,
          available: p1InContract + p1UnclaimedT1,
          totalVested: p1InContract + p1UnclaimedT1 + p1Allocated + p1Claimed,
          vestingReleased: p1Released,
          allocated: p1Allocated,
          claimed: p1Claimed,
          quarterlyCap: 350_000n * FORT,
          quarterSpent: 0n,
        },
        ...([2, 3, 4] as const).reduce((acc, pid) => {
          const unc = computeFip101Vested(pid, g, t1);
          acc[pid] = {
            poolId: pid,
            inContractAvailable: 0n,
            unclaimedVesting: unc,
            available: unc,
            totalVested: unc,
            vestingReleased: 0n,
            allocated: 0n,
            claimed: 0n,
            quarterlyCap: 0n,
            quarterSpent: 0n,
          };
          return acc;
        }, {} as Record<2 | 3 | 4, DaoStateSnapshot["pools"][PoolId]>),
      },
    };

    const next = advanceSnapshotVestingOnBlock(snap, 11, t2);
    expect(next.blockHeight).toBe(11);
    expect(next.blockTimestampMs).toBe(t2);
    expect(next.pools[1].unclaimedVesting).toBe(computeFip101Vested(1, g, t2) - p1Released);
    expect(next.pools[1].available).toBe(p1InContract + next.pools[1].unclaimedVesting);
    expect(next.pools[1].totalVested).toBe(
      p1InContract + next.pools[1].unclaimedVesting + p1Allocated + p1Claimed
    );
    expect(next.pools[1].allocated).toBe(p1Allocated);
    expect(next.pools[1].claimed).toBe(p1Claimed);
    expect(next.pools[1].unclaimedVesting > snap.pools[1].unclaimedVesting).toBe(true);
    expect(next.pools[4].totalVested).toBe(computeFip101Vested(4, g, t2));
    expect(next.grexieUnclaimedVesting).toBe(computeFip101Vested(0, g, t2) - gReleased);
    expect((next.grexieUnclaimedVesting ?? 0n) > (snap.grexieUnclaimedVesting ?? 0n)).toBe(true);
  });
});
