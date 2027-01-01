import { afterEach, describe, expect, it, vi } from "vitest";
import {
  advanceSnapshotVestingOnBlock,
  buildEmptySnapshot,
  callContractView,
  computeBugBountyVested,
  computeDaoPoolVested,
  computeFip101Vested,
  fetchBlockHeaderTimestamp,
  fetchServerConfig,
  getDirectRpcUrl,
  resetDirectRpcUrlOverrides,
} from "./daoClient";
import {
  AUTHORITY_REGISTRY_ADDRESS,
  BUG_BOUNTY_PORTAL_URL,
  BUG_BOUNTY_PROXY_ADDRESS,
  DAO_POOLS,
  LIQUIDITY_POOL_ADDRESS,
  MAINNET_GENESIS_CONTRACTS,
  MARANAIA_GENESIS_CONTRACTS,
  NETWORKS,
  V095_CONTRACT_CODE_HASHES,
  type DaoStateSnapshot,
  type PoolId,
} from "./types";

const FORT = 10n ** 18n;
const TERM_10Y_MS = 315_360_000_000;
const TERM_20Y_MS = 630_720_000_000;

describe("FIP-101 / FIP-119 / FIP-120 v0.9.5 live WebSocket vesting updates & genesis constants", () => {
  it("pins exact final v0.9.5 Maranaia genesis hash, Wasm code hashes, Bug Bounty, Authority Registry, and Liquidity Pool addresses", () => {
    expect(NETWORKS[4314].defaultGenesisHash).toBe(
      "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
    );
    expect(V095_CONTRACT_CODE_HASHES.FortitudeGrantsDAO.bytes).toBe(129_398);
    expect(V095_CONTRACT_CODE_HASHES.FortitudeGrantsDAO.sha3_256).toBe(
      "9d8d394e5be7689b06d2b5e1c95f0be132b4db63555f38043a998269e1f65006"
    );
    expect(BUG_BOUNTY_PORTAL_URL).toBe("https://bounty.fortitude.grexie.com");
    expect(BUG_BOUNTY_PROXY_ADDRESS[4314]).toBe(
      "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
    );
    expect(BUG_BOUNTY_PROXY_ADDRESS[4134]).toBe(
      "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
    );
    expect(AUTHORITY_REGISTRY_ADDRESS[4314]).toBe(
      "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8"
    );
    expect(AUTHORITY_REGISTRY_ADDRESS[4134]).toBe(
      "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
    );
    expect(LIQUIDITY_POOL_ADDRESS[4134]).toBe(
      "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe"
    );
    expect(LIQUIDITY_POOL_ADDRESS[4314]).toBe(
      "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh"
    );
    expect(
      MARANAIA_GENESIS_CONTRACTS.find((c) => c.id === "bug_bounty")?.address
    ).toBe("fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre");
    expect(
      MAINNET_GENESIS_CONTRACTS.find((c) => c.id === "bug_bounty")?.address
    ).toBe("fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96");
    expect(MARANAIA_GENESIS_CONTRACTS.length).toBe(11);
    expect(MAINNET_GENESIS_CONTRACTS.length).toBe(11);

    // Grants DAO 4-pool totals reflect exact Pool 3 70% / 30% split (27.9M DAO + 2.1M Bug Bounty)
    expect(DAO_POOLS.reduce((s, p) => s + p.capFort, 0)).toBe(27_900_000);
    expect(DAO_POOLS.reduce((s, p) => s + p.genesisUnlockFort, 0)).toBe(2_790_000);
    expect(DAO_POOLS.reduce((s, p) => s + p.annualVestingFort, 0)).toBe(1_255_500);
    const pool3 = DAO_POOLS.find((p) => p.id === 3)!;
    expect(pool3.capFort).toBe(4_900_000);
    expect(pool3.genesisUnlockFort).toBe(490_000);
    expect(pool3.annualVestingFort).toBe(220_500);
    // Single-proposal ceilings matching FortitudeGrantsDAO.for [L-1]
    expect(DAO_POOLS.map((p) => p.maxProposalFort)).toEqual([150_000, 75_000, 105_000, 40_000]);
  });

  it("matches exact v0.9.5 integer multi-horizon schedule for Grexie Dev (8M), DAO Pools 1..4 (27.9M), and Bug Bounty (2.1M)", () => {
    const g = 1_798_794_000_000;
    expect(computeFip101Vested(0, g, g - 1)).toBe(0n);
    expect(computeFip101Vested(0, g, g)).toBe(350_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_10Y_MS / 2)).toBe(4_175_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_10Y_MS)).toBe(8_000_000n * FORT);
    expect(computeFip101Vested(0, g, g + TERM_20Y_MS)).toBe(8_000_000n * FORT);

    expect(computeDaoPoolVested(1, g, g)).toBe(1_500_000n * FORT);
    expect(computeDaoPoolVested(2, g, g)).toBe(600_000n * FORT);
    expect(computeDaoPoolVested(3, g, g)).toBe(490_000n * FORT);
    expect(computeDaoPoolVested(4, g, g)).toBe(200_000n * FORT);
    expect(computeBugBountyVested(g, g)).toBe(210_000n * FORT);

    expect(computeDaoPoolVested(3, g, g + TERM_20Y_MS / 2)).toBe(2_695_000n * FORT);
    expect(computeBugBountyVested(g, g + TERM_20Y_MS / 2)).toBe(1_155_000n * FORT);
    expect(computeDaoPoolVested(3, g, g + TERM_20Y_MS)).toBe(4_900_000n * FORT);
    expect(computeBugBountyVested(g, g + TERM_20Y_MS)).toBe(2_100_000n * FORT);

    const daoAt = (t: number) =>
      ([1, 2, 3, 4] as const).reduce((acc, r) => acc + computeDaoPoolVested(r, g, t), 0n);
    expect(daoAt(g)).toBe(2_790_000n * FORT);
    expect(daoAt(g + TERM_20Y_MS / 2)).toBe(15_345_000n * FORT);
    expect(daoAt(g + TERM_20Y_MS)).toBe(27_900_000n * FORT);
  });

  it("advances Pools 1..4 (with 70% Pool 3 split), Bug Bounty (30%), and Grexie on new WS blocks", () => {
    const g = 1_798_794_000_000;
    const t1 = g + 100_000;
    const t2 = g + 160_000; // +60s later on new block
    const base = buildEmptySnapshot(4314, 10, t1, 18, 4, 4, 3);
    const p1Released = 500_000n * FORT;
    const p1InContract = 300_000n * FORT;
    const p1Allocated = 150_000n * FORT;
    const p1Claimed = 50_000n * FORT;
    const p1UnclaimedT1 = computeDaoPoolVested(1, g, t1) - p1Released;
    const gReleased = 350_000n * FORT;
    const gUnclaimedT1 = computeFip101Vested(0, g, t1) - gReleased;
    const bUnclaimedT1 = computeBugBountyVested(g, t1);

    const snap: DaoStateSnapshot = {
      ...base,
      isLive: true,
      vestingGenesisMs: g,
      grexieUnclaimedVesting: gUnclaimedT1,
      grexieVestingReleased: gReleased,
      bugBountyUnclaimedVesting: bUnclaimedT1,
      bugBountyVestingReleased: 0n,
      bugBountyTotalVested: bUnclaimedT1,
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
          const unc = computeDaoPoolVested(pid, g, t1);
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
    expect(next.pools[1].unclaimedVesting).toBe(computeDaoPoolVested(1, g, t2) - p1Released);
    expect(next.pools[1].available).toBe(p1InContract + next.pools[1].unclaimedVesting);
    expect(next.pools[1].totalVested).toBe(
      p1InContract + next.pools[1].unclaimedVesting + p1Allocated + p1Claimed
    );
    expect(next.pools[3].totalVested).toBe(computeDaoPoolVested(3, g, t2));
    expect(next.bugBountyTotalVested).toBe(computeBugBountyVested(g, t2));
    expect(next.pools[3].totalVested + (next.bugBountyTotalVested ?? 0n)).toBe(
      computeFip101Vested(3, g, t2)
    );
    expect(next.pools[4].totalVested).toBe(computeDaoPoolVested(4, g, t2));
    expect(next.grexieUnclaimedVesting).toBe(computeFip101Vested(0, g, t2) - gReleased);
    expect((next.grexieUnclaimedVesting ?? 0n) > (snap.grexieUnclaimedVesting ?? 0n)).toBe(true);
  });
});

describe("Direct Fortitude RPC routing with same-origin /rpc fallback", () => {
  afterEach(() => {
    resetDirectRpcUrlOverrides();
    vi.restoreAllMocks();
  });

  it("routes read-only /call and /block-header directly to Fortitude RPC without hammering /rpc proxy", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "https://rpc.testnet-maranaia.fortitude.grexie.com/call") {
        expect(init?.method).toBe("POST");
        expect(init?.cache).toBe("no-store");
        expect(init?.headers).toEqual({ "content-type": "application/json" });
        return new Response(JSON.stringify({ output_hex: "0x01020304" }), { status: 200 });
      }
      if (url === "https://rpc.testnet-maranaia.fortitude.grexie.com/block-header/42") {
        expect(init?.cache).toBe("no-store");
        return new Response(JSON.stringify({ height: 42, timestamp_ms: 1_800_000_000_000 }), {
          status: 200,
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    const out = await callContractView(
      4314,
      "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd])
    );
    expect(Array.from(out)).toEqual([1, 2, 3, 4]);

    const ts = await fetchBlockHeaderTimestamp(4314, 42);
    expect(ts).toBe(1_800_000_000_000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls.every(([u]) => !String(u).startsWith("/rpc"))).toBe(true);
  });

  it("falls back to same-origin /rpc only when direct RPC fails with a network/CORS error", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://rpc.testnet-maranaia.fortitude.grexie.com/")) {
        throw new TypeError("Failed to fetch (CORS/network)");
      }
      if (url === "/rpc/call") {
        return new Response(JSON.stringify({ output_hex: "0xdeadbeef" }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    const out = await callContractView(
      4314,
      "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      new Uint8Array([0x11, 0x22, 0x33, 0x44])
    );
    expect(Array.from(out)).toEqual([0xde, 0xad, 0xbe, 0xef]);
    expect(fetchMock.mock.calls.map(([u]) => String(u))).toEqual([
      "https://rpc.testnet-maranaia.fortitude.grexie.com/call",
      "/rpc/call",
    ]);
  });

  it("updates direct RPC URLs from /api/config only for valid https:// URLs", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      expect(String(input)).toBe("/api/config");
      return new Response(
        JSON.stringify({
          dao_contract_4314: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
          rpc_4314_url: "https://custom-rpc.testnet.fortitude.grexie.com/",
          rpc_4134_url: "http://insecure.example.com",
        }),
        { status: 200 }
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const cfg = await fetchServerConfig();
    expect(cfg.rpcUrls[4314]).toBe("https://custom-rpc.testnet.fortitude.grexie.com");
    expect(cfg.rpcUrls[4134]).toBeUndefined();
    expect(getDirectRpcUrl(4314)).toBe("https://custom-rpc.testnet.fortitude.grexie.com");
    expect(getDirectRpcUrl(4134)).toBe("https://rpc.mainnet.fortitude.grexie.com");
  });
});
