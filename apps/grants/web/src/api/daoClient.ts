/**
 * Fortitude Grants DAO RPC Client & FIP-4 Transaction Calldata Builders (`v0.9.5` / Protocol `V18`).
 *
 * Reads live state directly from Fortitude RPC (`/rpc` proxied by the Solid server to
 * Maranaia Chain 4314 or Mainnet Chain 4134) via `POST /call`, `GET /status`, and `GET /supply`.
 * Never holds private keys; every mutation produces exact FIP-4 calldata sent to Honeypot.
 */

import { formatErrorDetails } from "../analytics/consoleSanitizer";
import {
  type BootstrapDisclosureInput,
  Fip4Reader,
  ML_DSA_65_PUBKEY_LEN,
  ML_DSA_65_SIG_LEN,
  SEALED_ENVELOPE_BYTES,
  bytesToHex,
  computeSplitPayout,
  concatBytes,
  decodeFortAddress,
  deriveFip103SponsorId,
  deriveTag40,
  encodeBool,
  encodeBytes,
  encodeBytes32,
  encodeFortAddress,
  encodeString,
  encodeTag40Base36,
  encodeTag40Bytes,
  encodeU128Le,
  encodeU16Le,
  encodeU32Le,
  encodeU64Le,
  encodeU8,
  extractRawTag32Hex,
  fip4Selector,
  hexToBytes,
  normalizeTag40Str,
  parseAndValidateForts3,
  sha3Hex,
  splitPool3Release,
  validateBootstrapDisclosure,
  verifyTag40NonZero,
} from "../codec/fip4";
import {
  AUTHORITY_REGISTRY_ADDRESS,
  type BootstrapActionKind,
  type BootstrapActionRecord,
  type BootstrapActionState,
  BUG_BOUNTY_PROXY_ADDRESS,
  type CustodyAccounting,
  DAO_POOLS,
  type DaoProxyStatus,
  type DaoStateSnapshot,
  type GovernanceProposalKindHint,
  type GrantProposal,
  type GrantStatusInfo,
  GREXIE_VESTING_ADDRESS,
  type MilestoneBondState,
  NETWORKS,
  type NetworkId,
  type ParticipantRecord,
  type PoolAccounting,
  type PoolId,
  type ProposalContractSplit,
  type ProposalPoolId,
  type ProposalTallyInfo,
  type SponsoredContractEntry,
} from "./types";

/** Exact FIP-101 TreasuryVesting.claimable() selector (`0x30792662`). */
const VESTING_CLAIMABLE_SELECTOR = hexToBytes("0x30792662");
const FORT_UNIT_WEI = 10n ** 18n;
const FIP101_TERM_MS_10Y = 315_360_000_000n;
const FIP101_TERM_MS_20Y = 630_720_000_000n;
/** Role 0 initial Block-0 release (`350,000 FORT`, FIP-101/FIP-119 v0.9.5). */
const FIP101_ROLE0_INITIAL_WEI = 350_000n * FORT_UNIT_WEI;
const FIP101_CAPS_WEI: Record<0 | 1 | 2 | 3 | 4, bigint> = {
  0: 8_000_000n * FORT_UNIT_WEI,
  1: 15_000_000n * FORT_UNIT_WEI,
  2: 6_000_000n * FORT_UNIT_WEI,
  3: 7_000_000n * FORT_UNIT_WEI,
  4: 2_000_000n * FORT_UNIT_WEI,
};

const ZERO_BYTES32_HEX = `0x${"00".repeat(32)}`;
/** Canonical L1 precompile address forbidden as a proposal contract split target. */
const L1_PRECOMPILE_HEX =
  "0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627";

const POOL_ANNUAL_CAP_WEI: Record<1 | 2 | 3, bigint> = {
  1: 1_000_000n * FORT_UNIT_WEI,
  2: 540_000n * FORT_UNIT_WEI,
  3: 441_000n * FORT_UNIT_WEI,
};

/**
 * Exact FIP-101 / FIP-116 / FIP-119 / FIP-120 integer vesting formula matching
 * `fort-state/src/vesting.rs` byte-for-byte.
 * - Role 0 (`grexie_treasury`): `8,000,000 FORT` total (`350,000` Block-0 + `7,650,000` 10y linear).
 * - Roles 1..=4: `10%` Block-0 + `90%` 20y linear (for Role 3 combined 7M; use
 *   `computeDaoPoolVested(3, ...)` for the 70% DAO audits share and
 *   `computeBugBountyVested(...)` for the 30% Bug Bounty share).
 */
export function computeFip101Vested(
  role: 0 | 1 | 2 | 3 | 4,
  genesisMs: number,
  blockMs: number
): bigint {
  if (!Number.isSafeInteger(genesisMs) || !Number.isSafeInteger(blockMs) || blockMs < genesisMs) {
    return 0n;
  }
  const cap = FIP101_CAPS_WEI[role];
  const term = role === 0 ? FIP101_TERM_MS_10Y : FIP101_TERM_MS_20Y;
  const elapsedRaw = BigInt(blockMs - genesisMs);
  const elapsed = elapsedRaw > term ? term : elapsedRaw;
  const initial = role === 0 ? FIP101_ROLE0_INITIAL_WEI : cap / 10n;
  return initial + ((cap - initial) * elapsed) / term;
}

/** Cumulative Grants DAO vested amount for Pool `1..=4` (applying Pool 3's 70% DAO audits split). */
export function computeDaoPoolVested(
  poolId: PoolId,
  genesisMs: number,
  blockMs: number
): bigint {
  const raw = computeFip101Vested(poolId, genesisMs, blockMs);
  return poolId === 3 ? splitPool3Release(raw).auditsShare : raw;
}

/** Cumulative Bug Bounty Program vested amount (30% of Role 3: 210K genesis -> 2.1M over 20y). */
export function computeBugBountyVested(genesisMs: number, blockMs: number): bigint {
  return splitPool3Release(computeFip101Vested(3, genesisMs, blockMs)).bountyShare;
}

/**
 * Fetches the exact consensus `timestamp_ms` for `height` via `GET /rpc/block-header/<height>`.
 */
export async function fetchBlockHeaderTimestamp(
  chainId: NetworkId,
  height: number
): Promise<number | null> {
  if (!Number.isSafeInteger(height) || height <= 0) return null;
  try {
    const res = await fetchRpc(chainId, `/block-header/${height}`);
    if (!res.ok) return null;
    const hdr = (await res.json()) as { timestamp_ms?: unknown; height?: unknown };
    if (
      typeof hdr.timestamp_ms === "number" &&
      Number.isSafeInteger(hdr.timestamp_ms) &&
      hdr.timestamp_ms > 0
    ) {
      return hdr.timestamp_ms;
    }
    return null;
  } catch (e: unknown) {
    console.error("[grants:rpc] fetchBlockHeaderTimestamp failed", {
      chainId,
      height,
      ...formatErrorDetails(e),
    });
    return null;
  }
}

/**
 * Deterministically advances live vested amounts on a new WebSocket block with unchanged
 * `state_root` (`tx_count === 0`), keeping initial REST hydration as the verified baseline
 * for `inContractAvailable`, `allocated`, `claimed`, and on-chain `vestingReleased` counters.
 */
export function advanceSnapshotVestingOnBlock(
  prev: DaoStateSnapshot,
  nextHeight: number,
  nextTimestampMs?: number | null
): DaoStateSnapshot {
  const height = Math.max(prev.blockHeight, nextHeight);
  if (
    !prev.isLive ||
    typeof nextTimestampMs !== "number" ||
    !Number.isSafeInteger(nextTimestampMs) ||
    nextTimestampMs <= 0
  ) {
    return { ...prev, blockHeight: height };
  }
  const ts = Math.max(prev.blockTimestampMs, nextTimestampMs);
  const genesisMs = prev.vestingGenesisMs ?? NETWORKS[prev.chainId].vestingGenesisMs;
  if (!genesisMs || ts < genesisMs) {
    return { ...prev, blockHeight: height, blockTimestampMs: ts };
  }

  const nextPools = { ...prev.pools } as Record<PoolId, PoolAccounting>;
  for (const pid of [1, 2, 3, 4] as PoolId[]) {
    const cur = prev.pools[pid];
    if (!cur) continue;
    const cumulative = computeDaoPoolVested(pid, genesisMs, ts);
    const released =
      cur.vestingReleased !== undefined
        ? cur.vestingReleased
        : (() => {
            const prevCum = computeDaoPoolVested(pid, genesisMs, prev.blockTimestampMs);
            return prevCum > cur.unclaimedVesting ? prevCum - cur.unclaimedVesting : 0n;
          })();
    const unclaimedVesting = cumulative > released ? cumulative - released : 0n;
    const available = cur.inContractAvailable + unclaimedVesting;
    const totalVested = available + cur.allocated + cur.claimed;
    nextPools[pid] = {
      ...cur,
      unclaimedVesting,
      available,
      totalVested,
      vestingReleased: released,
    };
  }

  let grexieUnclaimedVesting = prev.grexieUnclaimedVesting;
  let grexieVestingReleased = prev.grexieVestingReleased;
  if (grexieUnclaimedVesting !== undefined) {
    const gCum = computeFip101Vested(0, genesisMs, ts);
    const gRel =
      grexieVestingReleased !== undefined
        ? grexieVestingReleased
        : (() => {
            const prevGCum = computeFip101Vested(0, genesisMs, prev.blockTimestampMs);
            return prevGCum > grexieUnclaimedVesting! ? prevGCum - grexieUnclaimedVesting! : 0n;
          })();
    grexieVestingReleased = gRel;
    grexieUnclaimedVesting = gCum > gRel ? gCum - gRel : 0n;
  }

  let bugBountyUnclaimedVesting = prev.bugBountyUnclaimedVesting;
  let bugBountyVestingReleased = prev.bugBountyVestingReleased;
  let bugBountyTotalVested = prev.bugBountyTotalVested;
  if (bugBountyUnclaimedVesting !== undefined || bugBountyTotalVested !== undefined) {
    const bCum = computeBugBountyVested(genesisMs, ts);
    const bRel =
      bugBountyVestingReleased !== undefined
        ? bugBountyVestingReleased
        : (() => {
            const prevBCum = computeBugBountyVested(genesisMs, prev.blockTimestampMs);
            const prevUncl = bugBountyUnclaimedVesting ?? 0n;
            return prevBCum > prevUncl ? prevBCum - prevUncl : 0n;
          })();
    bugBountyVestingReleased = bRel;
    bugBountyUnclaimedVesting = bCum > bRel ? bCum - bRel : 0n;
    bugBountyTotalVested = bCum;
  }

  return {
    ...prev,
    blockHeight: height,
    blockTimestampMs: ts,
    vestingGenesisMs: genesisMs,
    pools: nextPools,
    grexieUnclaimedVesting,
    grexieVestingReleased,
    bugBountyUnclaimedVesting,
    bugBountyVestingReleased,
    bugBountyTotalVested,
  };
}

const CONTRACT_STORAGE_PREFIX = "fortitude_grants:dao_contract:";

export function getSavedDaoContract(chainId: NetworkId): string {
  try {
    return localStorage.getItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`)?.trim() || "";
  } catch {
    return "";
  }
}

export function setSavedDaoContract(chainId: NetworkId, address: string): void {
  try {
    const clean = address.trim();
    if (clean) localStorage.setItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`, clean);
    else localStorage.removeItem(`${CONTRACT_STORAGE_PREFIX}${chainId}`);
  } catch {}
}

const directRpcOverrides: Partial<Record<NetworkId, string>> = {};

function sanitizeHttpsRpcUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash
    ) {
      return null;
    }
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
  } catch {
    return null;
  }
}

export function getDirectRpcUrl(chainId: NetworkId): string {
  return directRpcOverrides[chainId] || NETWORKS[chainId].directRpcUrl;
}

export function resetDirectRpcUrlOverrides(): void {
  delete directRpcOverrides[4314];
  delete directRpcOverrides[4134];
}

export async function fetchServerConfig(): Promise<{
  daoContracts: Partial<Record<NetworkId, string>>;
  rpcUrls: Partial<Record<NetworkId, string>>;
}> {
  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (!res.ok) return { daoContracts: {}, rpcUrls: {} };
    const data = (await res.json()) as {
      dao_contract_4314?: string;
      dao_contract_4134?: string;
      rpc_4314_url?: string;
      rpc_4134_url?: string;
    };
    const daoContracts: Partial<Record<NetworkId, string>> = {};
    const rpcUrls: Partial<Record<NetworkId, string>> = {};
    if (data.dao_contract_4314) daoContracts[4314] = data.dao_contract_4314;
    if (data.dao_contract_4134) daoContracts[4134] = data.dao_contract_4134;
    const rpc4314 = sanitizeHttpsRpcUrl(data.rpc_4314_url);
    if (rpc4314) {
      directRpcOverrides[4314] = rpc4314;
      rpcUrls[4314] = rpc4314;
    }
    const rpc4134 = sanitizeHttpsRpcUrl(data.rpc_4134_url);
    if (rpc4134) {
      directRpcOverrides[4134] = rpc4134;
      rpcUrls[4134] = rpc4134;
    }
    return { daoContracts, rpcUrls };
  } catch (e: unknown) {
    console.error("[grants:rpc] fetchServerConfig failed", formatErrorDetails(e));
    return { daoContracts: {}, rpcUrls: {} };
  }
}

function rpcProxyUrl(chainId: NetworkId, path: string): string {
  const clean = path.startsWith("/") ? path : `/${path}`;
  return chainId === 4134 ? `/rpc${clean}?chain=4134` : `/rpc${clean}`;
}

/**
 * Routes read-only browser RPC calls directly to Fortitude RPC first (CORS-enabled, zero Solid
 * Hosted proxy/DB contention), falling back to same-origin `/rpc/...` ONLY when the direct
 * fetch throws a network or CORS error.
 */
async function fetchRpc(
  chainId: NetworkId,
  path: string,
  init?: RequestInit
): Promise<Response> {
  const clean = path.startsWith("/") ? path : `/${path}`;
  const reqInit: RequestInit = { cache: "no-store", ...init };
  const directBase = getDirectRpcUrl(chainId);
  if (directBase) {
    try {
      return await fetch(`${directBase}${clean}`, reqInit);
    } catch {
      // Direct network/CORS failure: fall back once to same-origin Solid proxy.
    }
  }
  return fetch(rpcProxyUrl(chainId, clean), reqInit);
}

export async function callContractView(
  chainId: NetworkId,
  contract: string,
  payload: Uint8Array
): Promise<Uint8Array> {
  const body = JSON.stringify({
    to: contract,
    data: bytesToHex(payload, true),
    gas_limit: 2_000_000,
  });
  let lastErr: unknown = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, attempt === 1 ? 250 : 650));
    }
    try {
      const res = await fetchRpc(chainId, "/call", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body,
      });
      if (!res.ok) {
        const err = new Error(`RPC /call failed (HTTP ${res.status})`);
        if (res.status >= 500 || res.status === 429 || res.status === 408) {
          lastErr = err;
          continue;
        }
        throw err;
      }
      const json = (await res.json()) as {
        status?: string;
        output_hex?: string;
        output?: string | number[];
        error?: string;
      };
      if (json.error) throw new Error(json.error);
      if (typeof json.output_hex === "string") return hexToBytes(json.output_hex);
      if (typeof json.output === "string") return hexToBytes(json.output);
      if (Array.isArray(json.output)) return Uint8Array.from(json.output);
      return new Uint8Array(0);
    } catch (e) {
      lastErr = e;
      if (e instanceof Error && e.message.startsWith("RPC /call failed (HTTP 4")) {
        console.error("[grants:rpc] callContractView failed", {
          chainId,
          attempt,
          ...formatErrorDetails(e),
        });
        throw e;
      }
      if (attempt === 2) {
        console.error("[grants:rpc] callContractView failed", {
          chainId,
          attempt,
          ...formatErrorDetails(e),
        });
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("RPC /call failed");
}

export function normalizeTag32Hex(tag: string | null | undefined): string | null {
  return extractRawTag32Hex(tag);
}

export function isGrantAuthorityCaller(
  callerTag: string | null | undefined,
  grantAuthority: string | null | undefined
): boolean {
  if (typeof callerTag !== "string" || typeof grantAuthority !== "string") return false;
  const tc = callerTag.trim();
  const tg = grantAuthority.trim();
  if (!tc || !tg) return false;
  if (/^ft1/i.test(tc) && /^ft1/i.test(tg)) {
    const na = normalizeTag40Str(tc);
    const nb = normalizeTag40Str(tg);
    return Boolean(na && nb && na === nb);
  }
  const a = extractRawTag32Hex(tc);
  const b = extractRawTag32Hex(tg);
  return Boolean(a && b && a === b);
}

export async function lookupCallerTagByDisplayAddr(
  chainId: NetworkId,
  contract: string,
  fort1Address: string
): Promise<string | null> {
  if (!contract || !fort1Address) return null;
  const addrBytes = decodeFortAddress(fort1Address);
  const out = await callContractView(
    chainId,
    contract,
    concatBytes(fip4Selector("tagByDisplayAddr(bytes32)"), addrBytes)
  );
  if (out.length < 40) return null;
  const tag40 = out.slice(0, 40);
  if (!verifyTag40NonZero(tag40, chainId, contract)) return null;
  return encodeTag40Base36(tag40);
}

/**
 * Queries `getMilestoneBondState(grantId, milestoneIdx, challenger)` for a specific milestone
 * and challenger tag40 (G4).
 */
export async function fetchMilestoneBondState(
  chainId: NetworkId,
  daoContract: string,
  grantId: number,
  milestoneIdx: number,
  challengerTag40?: string | null
): Promise<MilestoneBondState | null> {
  if (!daoContract || grantId < 1 || milestoneIdx < 0 || milestoneIdx > 255) return null;
  try {
    const tagBytes = challengerTag40
      ? encodeTag40Bytes(challengerTag40, chainId, daoContract)
      : new Uint8Array(40);
    const out = await callContractView(
      chainId,
      daoContract,
      concatBytes(
        fip4Selector("getMilestoneBondState(u64,u8,tag40)"),
        encodeU64Le(grantId),
        encodeU8(milestoneIdx),
        tagBytes
      )
    );
    if (out.length < 34) return null;
    const r = new Fip4Reader(out);
    return {
      grantId,
      milestoneIdx,
      status: r.readU8() as 0 | 1 | 2,
      totalBond: r.readU128(),
      challengerBond: r.readU128(),
      claimed: r.readBool(),
    };
  } catch {
    return null;
  }
}

/**
 * Queries `getApplicantAllocation180d(tag40)` returning rolling 180-day allocation and active grant count (P2-3).
 */
export async function fetchApplicantAllocation180d(
  chainId: NetworkId,
  daoContract: string,
  tag40: string
): Promise<{ allocated180d: bigint; activeGrants: number } | null> {
  if (!daoContract || !tag40) return null;
  try {
    const tagBytes = encodeTag40Bytes(tag40, chainId, daoContract);
    const out = await callContractView(
      chainId,
      daoContract,
      concatBytes(fip4Selector("getApplicantAllocation180d(tag40)"), tagBytes)
    );
    if (out.length < 17) return null;
    const r = new Fip4Reader(out);
    return {
      allocated180d: r.readU128(),
      activeGrants: r.readU8(),
    };
  } catch {
    return null;
  }
}

/**
 * `[DAO-003]` Exchanges the authenticated same-origin `grants_session` cookie bound to
 * `callerTag` (`ft1...` tag40 or 32B raw hex) for a short-lived single-purpose `gs_...`
 * sponsor auth token for Honeypot.
 */
export async function fetchSponsorAuthToken(
  chainId: NetworkId,
  callerTag: string
): Promise<string | null> {
  const normTag = extractRawTag32Hex(callerTag);
  if (!normTag) return null;
  try {
    const res = await fetch("/api/sponsor/auth-token", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ chain_id: chainId, caller_tag: normTag }),
    });
    if (!res.ok) return null;
    const data = (await res.json().catch(() => ({}))) as { sponsor_auth_token?: unknown };
    return typeof data.sponsor_auth_token === "string" &&
      data.sponsor_auth_token.startsWith("gs_")
      ? data.sponsor_auth_token
      : null;
  } catch (e: unknown) {
    console.error("[grants:rpc] fetchSponsorAuthToken failed", {
      chainId,
      ...formatErrorDetails(e),
    });
    return null;
  }
}

// ============================================================================
// Exact FIP-4 Write Calldata Builders (Matches FortitudeGrantsDAO.for v0.9.5)
// ============================================================================

function requireNonZeroTag32(tagInput: string | undefined, label: string): Uint8Array {
  const norm = extractRawTag32Hex(tagInput);
  if (!norm) {
    throw new Error(`${label} is required and must be a non-zero ft1... tag40 or 32-byte raw tag`);
  }
  return encodeBytes32(norm);
}

function requireNonZeroTag40(
  tagInput: string | undefined,
  label: string,
  chainId?: NetworkId,
  daoContract?: string
): Uint8Array {
  if (!tagInput || !tagInput.trim()) {
    throw new Error(`${label} is required (expected 65-char ft1... tag40)`);
  }
  const bytes = encodeTag40Bytes(tagInput, chainId, daoContract);
  let nonZero = 0;
  for (let i = 0; i < 32; i++) nonZero |= bytes[i];
  if (nonZero === 0) {
    throw new Error(`${label} must be a non-zero tag40`);
  }
  return bytes;
}

function requireNonEmptyProofBytes(proofHex: string | undefined, label: string): Uint8Array {
  const trimmed = (proofHex ?? "").trim();
  if (!trimmed) {
    throw new Error(`${label} is required for hardened FortitudeGrantsDAO calls`);
  }
  const bytes = hexToBytes(trimmed);
  if (bytes.length === 0) {
    throw new Error(`${label} cannot be empty`);
  }
  return bytes;
}

function encodeDisclosureFields(disclosure: BootstrapDisclosureInput): Uint8Array {
  const res = validateBootstrapDisclosure(disclosure);
  if (!res.ok) {
    throw new Error(res.error);
  }
  return concatBytes(
    encodeString(disclosure.targetName.trim()),
    encodeString(disclosure.reason.trim()),
    encodeString(disclosure.rationaleUrl.trim()),
    res.rationaleHashBytes
  );
}

function requireReasonText(reason: string): string {
  const trimmed = reason.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error("Reason must be 1-512 characters");
  }
  return trimmed;
}

/**
 * `[DAO-001]` `[DAO-009]` Always encodes hardened
 * `registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)` with `bytes32(0)`
 * for `fortDisplayAddr` and a mandatory L2 STARK PoP (`callerTagHex`, `zkProofHex`).
 */
export function encodeRegisterParticipantCalldata(args: {
  handle: string;
  profileUri: string;
  fort1DisplayAddress?: string;
  forts3Address: string;
  callerTagHex: string;
  zkProofHex: string;
}): string {
  const parsed = parseAndValidateForts3(args.forts3Address);
  const zeroDisplay = new Uint8Array(32);
  const callerTag = requireNonZeroTag32(args.callerTagHex, "callerTagHex");
  const zkProof = requireNonEmptyProofBytes(
    args.zkProofHex,
    "L2 STARK Proof-of-Possession (zkProofHex)"
  );
  const payload = concatBytes(
    fip4Selector("registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)"),
    encodeString(args.handle.trim()),
    encodeString(args.profileUri.trim()),
    zeroDisplay,
    parsed.spendPk,
    encodeBytes(parsed.viewingEk),
    parsed.checksum,
    callerTag,
    encodeU32Le(zkProof.length),
    zkProof
  );
  return bytesToHex(payload, true);
}

export function encodeLinkDisplayAddressCalldata(args: {
  fort1DisplayAddress: string;
  mlDsaPkHex: string;
  mlDsaSigHex: string;
}): string {
  const displayBytes = decodeFortAddress(args.fort1DisplayAddress);
  const pkBytes = hexToBytes(args.mlDsaPkHex);
  const sigBytes = hexToBytes(args.mlDsaSigHex);
  return bytesToHex(
    concatBytes(
      fip4Selector("linkDisplayAddress(bytes32,bytes,bytes)"),
      displayBytes,
      encodeBytes(pkBytes),
      encodeBytes(sigBytes)
    ),
    true
  );
}

export function encodeLinkAliasCalldata(args: {
  shortAddr: string;
  mlDsaPkHex?: string;
  mlDsaSigHex?: string;
}): string {
  const shortBytes = encodeBytes32(args.shortAddr);
  const pkBytes = args.mlDsaPkHex?.trim() ? hexToBytes(args.mlDsaPkHex) : new Uint8Array(0);
  const sigBytes = args.mlDsaSigHex?.trim() ? hexToBytes(args.mlDsaSigHex) : new Uint8Array(0);
  return bytesToHex(
    concatBytes(
      fip4Selector("linkAlias(bytes32,bytes,bytes)"),
      shortBytes,
      encodeBytes(pkBytes),
      encodeBytes(sigBytes)
    ),
    true
  );
}

export function encodeSyncDecayedReputationCalldata(
  accountTag40: string,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("syncDecayedReputation(tag40)"),
      requireNonZeroTag40(accountTag40, "accountTag40", chainId, daoContract)
    ),
    true
  );
}

export function encodeRefreshMyActivityCalldata(): string {
  return bytesToHex(fip4Selector("refreshMyActivity()"), true);
}

export function encodeTransferGrantAuthorityCalldata(
  newAuthorityTag40: string,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("transferGrantAuthority(tag40)"),
      requireNonZeroTag40(newAuthorityTag40, "newAuthorityTag40", chainId, daoContract)
    ),
    true
  );
}

export function encodeAcceptGrantAuthorityCalldata(actionId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("acceptGrantAuthority(u64)"), encodeU64Le(actionId)),
    true
  );
}

// --- v0.9.5 G1 Bounded Bootstrap Scheduling (Mandatory 7-Day Timelock + 4-Field Disclosure) ---

export function encodeAuthorityAwardGrantCalldata(
  proposalId: number,
  disclosure: BootstrapDisclosureInput
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("authorityAwardGrant(u64,string,string,string,bytes32)"),
      encodeU64Le(proposalId),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeRevokeGrantCalldata(
  proposalId: number,
  fraudSlash: boolean,
  disclosure: BootstrapDisclosureInput
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("revokeGrant(u64,bool,string,string,string,bytes32)"),
      encodeU64Le(proposalId),
      encodeBool(fraudSlash),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeSetReputationCalldata(args: {
  accountTagHex: string;
  validatorBps: number;
  storageUnits: number;
  reviewerBps: number;
  disclosure: BootstrapDisclosureInput;
  chainId?: NetworkId;
  daoContract?: string;
}): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)"),
      requireNonZeroTag40(args.accountTagHex, "participant tag40", args.chainId, args.daoContract),
      encodeU16Le(args.validatorBps),
      encodeU64Le(args.storageUnits),
      encodeU16Le(args.reviewerBps),
      encodeDisclosureFields(args.disclosure)
    ),
    true
  );
}

export function encodeSlashValidatorStandingCalldata(
  accountTag40: string,
  disclosure: BootstrapDisclosureInput,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("slashValidatorStanding(tag40,string,string,string,bytes32)"),
      requireNonZeroTag40(accountTag40, "accountTag40", chainId, daoContract),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeSetPoolQuarterlyCapCalldata(
  poolId: PoolId,
  capWei: bigint,
  disclosure: BootstrapDisclosureInput
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)"),
      encodeU8(poolId),
      encodeU128Le(capWei),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeSetGovernanceParamsCalldata(args: {
  votingPeriodMs: bigint | number;
  timelockMs: bigint | number;
  quorumBps: number;
  approvalBps: number;
  disclosure: BootstrapDisclosureInput;
}): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)"),
      encodeU64Le(args.votingPeriodMs),
      encodeU64Le(args.timelockMs),
      encodeU16Le(args.quorumBps),
      encodeU16Le(args.approvalBps),
      encodeDisclosureFields(args.disclosure)
    ),
    true
  );
}

export function encodeScheduleSetModeratorCalldata(
  accountTag40: string,
  disclosure: BootstrapDisclosureInput,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("scheduleSetModerator(tag40,string,string,string,bytes32)"),
      requireNonZeroTag40(accountTag40, "moderator tag40", chainId, daoContract),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeScheduleUnblacklistCalldata(args: {
  accountTag40?: string;
  displayAddress?: string;
  disclosure: BootstrapDisclosureInput;
  chainId?: NetworkId;
  daoContract?: string;
}): string {
  const tagBytes = args.accountTag40?.trim()
    ? encodeTag40Bytes(args.accountTag40.trim(), args.chainId, args.daoContract)
    : new Uint8Array(40);
  const dispBytes = args.displayAddress?.trim()
    ? encodeBytes32(args.displayAddress.trim())
    : new Uint8Array(32);
  const hasTag = tagBytes.slice(0, 32).some((b) => b !== 0);
  const hasDisp = dispBytes.some((b) => b !== 0);
  if (!hasTag && !hasDisp) {
    throw new Error("Provide either a non-zero participant tag40 or fort1... display address");
  }
  return bytesToHex(
    concatBytes(
      fip4Selector("scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)"),
      tagBytes,
      dispBytes,
      encodeDisclosureFields(args.disclosure)
    ),
    true
  );
}

export function encodeScheduleTransferGrantAuthorityCalldata(
  newAuthorityTag40: string,
  disclosure: BootstrapDisclosureInput,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)"),
      requireNonZeroTag40(newAuthorityTag40, "newAuthorityTag40", chainId, daoContract),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeScheduleBridgePool4ToL1Calldata(args: {
  targetContract: string;
  sponsorIdHex: string;
  sponsorPubkeyHex: string;
  sponsorPopSigHex: string;
  disclosure: BootstrapDisclosureInput;
}): string {
  const targetBytes = args.targetContract.trim().toLowerCase().startsWith("fort1")
    ? decodeFortAddress(args.targetContract)
    : encodeBytes32(args.targetContract);
  const sponsorIdBytes = encodeBytes32(args.sponsorIdHex);
  const spkBytes = hexToBytes(args.sponsorPubkeyHex);
  if (spkBytes.length !== ML_DSA_65_PUBKEY_LEN) {
    throw new Error(`sponsorPubkeyHex must be ${ML_DSA_65_PUBKEY_LEN} bytes`);
  }
  const ssigBytes = hexToBytes(args.sponsorPopSigHex);
  if (ssigBytes.length !== ML_DSA_65_SIG_LEN) {
    throw new Error(`sponsorPopSigHex must be ${ML_DSA_65_SIG_LEN} bytes`);
  }
  const derivedSponsorId = deriveFip103SponsorId(spkBytes);
  if (bytesToHex(derivedSponsorId) !== bytesToHex(sponsorIdBytes)) {
    throw new Error("sponsorPubkeyHex does not match canonical FIP-103 sponsor_id");
  }
  return bytesToHex(
    concatBytes(
      fip4Selector(
        "scheduleBridgePool4ToL1(bytes32,bytes32,bytes,bytes,string,string,string,bytes32)"
      ),
      targetBytes,
      sponsorIdBytes,
      encodeBytes(spkBytes),
      encodeBytes(ssigBytes),
      encodeDisclosureFields(args.disclosure)
    ),
    true
  );
}

export function encodeRecordSponsoredUsageCalldata(
  targetContract: string,
  amountWei: bigint,
  disclosure: BootstrapDisclosureInput
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("recordSponsoredUsage(bytes32,uint128,string,string,string,bytes32)"),
      encodeBytes32(targetContract),
      encodeU128Le(amountWei),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

export function encodeScheduleSetAliasRegistryCalldata(
  registryAddress: string,
  disclosure: BootstrapDisclosureInput
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("scheduleSetAliasRegistry(address,string,string,string,bytes32)"),
      encodeBytes32(registryAddress),
      encodeDisclosureFields(disclosure)
    ),
    true
  );
}

// --- v0.9.5 G1 Bootstrap Action Lifecycle ---

export function encodeAdvanceBootstrapSnapshotCalldata(actionId: number, maxSteps = 128): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("advanceBootstrapSnapshot(u64,u64)"),
      encodeU64Le(actionId),
      encodeU64Le(maxSteps)
    ),
    true
  );
}

export function encodeExecuteBootstrapActionCalldata(actionId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("executeBootstrapAction(u64)"), encodeU64Le(actionId)),
    true
  );
}

export function encodeCancelBootstrapActionCalldata(actionId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("cancelBootstrapAction(u64)"), encodeU64Le(actionId)),
    true
  );
}

export function encodeAuthorityVetoBootstrapActionCalldata(
  actionId: number,
  reason: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("authorityVetoBootstrapAction(u64,string)"),
      encodeU64Le(actionId),
      encodeString(requireReasonText(reason))
    ),
    true
  );
}

export function encodeExpireBootstrapActionCalldata(actionId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("expireBootstrapAction(u64)"), encodeU64Le(actionId)),
    true
  );
}

export function encodePublicVetoBootstrapActionCalldata(actionId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("publicVetoBootstrapAction(u64)"), encodeU64Le(actionId)),
    true
  );
}

export function encodeAuthorityVetoProposalCalldata(proposalId: number, reason: string): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("authorityVetoProposal(u64,string)"),
      encodeU64Le(proposalId),
      encodeString(requireReasonText(reason))
    ),
    true
  );
}

// --- Governance, Paged Snapshot/Tally (G2), Expiry (G3), Milestone Disputes & Bonds (G4 / P2-4) ---

export function encodeProposeGovActionCalldata(args: {
  kind: number;
  targetTag40OrAddr: string;
  validatorBps: number;
  storageUnits: number;
  reviewerBps: number;
  chainId?: NetworkId;
  daoContract?: string;
}): string {
  // For Tier 4 upgrade (k=5), freeze (k=6), or alias registry (k=7), callers may supply a fort1...
  // contract address which is derived into its contract+chain-bound tag40 for the DAO proxy.
  const targetTrimmed = args.targetTag40OrAddr.trim();
  const targetBytes =
    targetTrimmed.toLowerCase().startsWith("fort1") &&
    args.chainId !== undefined &&
    args.daoContract
      ? deriveTag40(decodeFortAddress(targetTrimmed), args.chainId, args.daoContract)
      : requireNonZeroTag40(targetTrimmed, "targetTag40", args.chainId, args.daoContract);
  return bytesToHex(
    concatBytes(
      fip4Selector("proposeGovAction(u8,tag40,u16,u64,u16)"),
      encodeU8(args.kind),
      targetBytes,
      encodeU16Le(args.validatorBps),
      encodeU64Le(args.storageUnits),
      encodeU16Le(args.reviewerBps)
    ),
    true
  );
}

/**
 * Encodes `proposeBountyTopUp(u8,uint128,u8)` (`0x7496cfb5`, `k == 8`, `FIP-120`) to propose a
 * voluntary one-way top-up from Pool 1, 2, or 3 into `FortitudeBugBountyProxy`
 * (`bucket = 0` Pre-Mainnet or `1` Post-Mainnet).
 */
export function encodeProposeBountyTopUpCalldata(args: {
  poolId: 1 | 2 | 3;
  amountWei: bigint;
  bucket: 0 | 1;
}): string {
  if (args.poolId !== 1 && args.poolId !== 2 && args.poolId !== 3) {
    throw new Error("Bounty top-up source pool must be Pool 1, Pool 2, or Pool 3");
  }
  if (args.bucket !== 0 && args.bucket !== 1) {
    throw new Error("Bug bounty bucket must be 0 (Pre-Mainnet) or 1 (Post-Mainnet)");
  }
  if (args.amountWei <= 0n || args.amountWei > POOL_ANNUAL_CAP_WEI[args.poolId]) {
    throw new Error(
      `Top-up amount must be > 0 and <= Pool ${args.poolId} annual cap (${Number(POOL_ANNUAL_CAP_WEI[args.poolId] / FORT_UNIT_WEI).toLocaleString()} FORT)`
    );
  }
  return bytesToHex(
    concatBytes(
      fip4Selector("proposeBountyTopUp(u8,uint128,u8)"),
      encodeU8(args.poolId),
      encodeU128Le(args.amountWei),
      encodeU8(args.bucket)
    ),
    true
  );
}

export function encodeGovUpdateReputationCalldata(proposalId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("govUpdateReputation(u64)"), encodeU64Le(proposalId)),
    true
  );
}

export function encodeRenounceGrantAuthorityCalldata(): string {
  return bytesToHex(fip4Selector("renounceGrantAuthority()"), true);
}

export function encodeVoteRevokeGrantCalldata(proposalId: number, fraudSlash: boolean): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("voteRevokeGrant(u64,bool)"),
      encodeU64Le(proposalId),
      encodeBool(fraudSlash)
    ),
    true
  );
}

export function encodeAdvanceProposalSnapshotCalldata(
  proposalId: number,
  maxSteps = 128
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("advanceProposalSnapshot(u64,u64)"),
      encodeU64Le(proposalId),
      encodeU64Le(maxSteps)
    ),
    true
  );
}

export function encodeAdvanceProposalTallyCalldata(proposalId: number, maxSteps = 128): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("advanceProposalTally(u64,u64)"),
      encodeU64Le(proposalId),
      encodeU64Le(maxSteps)
    ),
    true
  );
}

export function encodeExpireProposalCalldata(proposalId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("expireProposal(u64)"), encodeU64Le(proposalId)),
    true
  );
}

export function encodeAdvanceMilestoneSnapshotCalldata(grantId: number, maxSteps = 128): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("advanceMilestoneSnapshot(u64,u64)"),
      encodeU64Le(grantId),
      encodeU64Le(maxSteps)
    ),
    true
  );
}

export function encodeFinalizeMilestoneCalldata(grantId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("finalizeMilestone(u64)"), encodeU64Le(grantId)),
    true
  );
}

export function encodeReclaimExpiredGrantCalldata(grantId: number): string {
  return bytesToHex(
    concatBytes(fip4Selector("reclaimExpiredGrant(u64)"), encodeU64Le(grantId)),
    true
  );
}

/**
 * Encodes `claimChallengeBondRefund(u64,u8,bytes)` (`G4` / `FIP-115` / `FIP-118`) with a
 * 1,813-byte zero placeholder at byte offset 15 (`selector[4] || grantId[8] || msIdx[1] || u16_len[2]`)
 * paired with a Honeypot `fip115_sealed` `payout_slots` descriptor.
 */
export function encodeClaimChallengeBondRefundCalldata(
  grantId: number,
  milestoneIdx: number,
  refundWei: bigint
): {
  dataHex: string;
  payoutSlots: [
    {
      byte_offset: number;
      encoding: "fip115_sealed";
      amount_base_units: string;
      memo: string;
    },
  ];
} {
  if (refundWei <= 0n || refundWei >= 1n << 128n) {
    throw new Error("Refund amount must be a positive uint128 value");
  }
  const placeholderEnvelope = new Uint8Array(SEALED_ENVELOPE_BYTES);
  const payload = concatBytes(
    fip4Selector("claimChallengeBondRefund(u64,u8,bytes)"),
    encodeU64Le(grantId),
    encodeU8(milestoneIdx),
    encodeBytes(placeholderEnvelope)
  );
  return {
    dataHex: bytesToHex(payload, true),
    payoutSlots: [
      {
        byte_offset: 4 + 8 + 1 + 2,
        encoding: "fip115_sealed",
        amount_base_units: refundWei.toString(),
        memo: `FIP-116 Bond Refund Grant #${grantId} MS #${milestoneIdx + 1}`,
      },
    ],
  };
}

/**
 * `[DAO-001]` Always encodes hardened `bridgePool4ToL1(bytes32,bytes32,bytes,bytes)`
 * requiring full 1,952-byte ML-DSA-65 `sponsorPubkeyHex` (matching canonical
 * `"fort:fip103:sponsor-id:v1:"` derivation of `sponsorIdHex`) and 3,309-byte `sponsorPopSigHex`.
 */
export function encodeBridgePool4ToL1Calldata(
  targetContract: string,
  sponsorIdHex: string,
  sponsorPubkeyHex: string,
  sponsorPopSigHex: string
): string {
  const targetBytes = targetContract.trim().toLowerCase().startsWith("fort1")
    ? decodeFortAddress(targetContract)
    : encodeBytes32(targetContract);
  const sponsorIdBytes = encodeBytes32(sponsorIdHex);
  if (!sponsorPubkeyHex || !sponsorPubkeyHex.trim()) {
    throw new Error(
      "ML-DSA-65 sponsorPubkeyHex (1,952 bytes) is required for hardened bridgePool4ToL1"
    );
  }
  if (!sponsorPopSigHex || !sponsorPopSigHex.trim()) {
    throw new Error(
      "ML-DSA-65 sponsorPopSigHex (3,309 bytes) is required for hardened bridgePool4ToL1"
    );
  }
  const spkBytes = hexToBytes(sponsorPubkeyHex);
  if (spkBytes.length !== ML_DSA_65_PUBKEY_LEN) {
    throw new Error(
      `sponsorPubkeyHex must be exactly ${ML_DSA_65_PUBKEY_LEN} bytes (ML-DSA-65), got ${spkBytes.length}`
    );
  }
  const ssigBytes = hexToBytes(sponsorPopSigHex);
  if (ssigBytes.length !== ML_DSA_65_SIG_LEN) {
    throw new Error(
      `sponsorPopSigHex must be exactly ${ML_DSA_65_SIG_LEN} bytes (ML-DSA-65), got ${ssigBytes.length}`
    );
  }
  const derivedSponsorId = deriveFip103SponsorId(spkBytes);
  if (bytesToHex(derivedSponsorId) !== bytesToHex(sponsorIdBytes)) {
    throw new Error(
      "sponsorPubkeyHex does not derive sponsorIdHex under canonical FIP-103 domain `fort:fip103:sponsor-id:v1:`"
    );
  }
  return bytesToHex(
    concatBytes(
      fip4Selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)"),
      targetBytes,
      sponsorIdBytes,
      encodeBytes(spkBytes),
      encodeBytes(ssigBytes)
    ),
    true
  );
}

/**
 * `[DAO-001]` Always encodes hardened
 * `updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)` with mandatory L2 STARK PoP.
 */
export function encodeUpdateReceivingAddressCalldata(
  forts3Address: string,
  callerTagHex: string,
  zkProofHex: string
): string {
  const parsed = parseAndValidateForts3(forts3Address);
  const callerTag = requireNonZeroTag32(callerTagHex, "callerTagHex");
  const zkProof = requireNonEmptyProofBytes(
    zkProofHex,
    "L2 STARK Proof-of-Possession (zkProofHex)"
  );
  const payload = concatBytes(
    fip4Selector("updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)"),
    parsed.spendPk,
    encodeBytes(parsed.viewingEk),
    parsed.checksum,
    callerTag,
    encodeU32Le(zkProof.length),
    zkProof
  );
  return bytesToHex(payload, true);
}

export function encodeSubmitProposalCalldata(args: {
  poolId: PoolId;
  title: string;
  specUri: string;
  specHashHex?: string;
  requestedAmountWei: bigint;
  upfrontBps: number;
  cliffDurationMs: bigint;
  vestingDurationMs: bigint;
  milestoneCount: number;
  sponsoredContract?: string;
  maxFeePerTxWei?: bigint;
  maxSpendPerEpochWei?: bigint;
}): string {
  const specHash = args.specHashHex
    ? encodeBytes32(args.specHashHex)
    : encodeBytes32(sha3Hex(`${args.title}\n${args.specUri}`));
  const sponsoredBytes =
    args.poolId === 4 && args.sponsoredContract?.trim()
      ? encodeBytes32(args.sponsoredContract.trim())
      : new Uint8Array(32);

  const payload = concatBytes(
    fip4Selector(
      "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)"
    ),
    encodeU8(args.poolId),
    encodeString(args.title.trim()),
    encodeString(args.specUri.trim()),
    specHash,
    encodeU128Le(args.requestedAmountWei),
    encodeU16Le(args.poolId === 4 ? 0 : args.upfrontBps),
    encodeU64Le(args.cliffDurationMs),
    encodeU64Le(args.vestingDurationMs),
    encodeU8(args.milestoneCount),
    sponsoredBytes,
    encodeU128Le(args.maxFeePerTxWei ?? 0n),
    encodeU128Le(args.maxSpendPerEpochWei ?? 0n)
  );
  return bytesToHex(payload, true);
}

export function encodeSubmitProposalWithSplitCalldata(args: {
  poolId: PoolId;
  title: string;
  specUri: string;
  specHashHex?: string;
  requestedAmountWei: bigint;
  upfrontBps: number;
  cliffDurationMs: bigint;
  vestingDurationMs: bigint;
  milestoneCount: number;
  contractRecipient: string;
  contractShareBps: number;
  contractCalldataHex?: string;
  daoContract?: string;
}): string {
  if (args.poolId === 4) {
    throw new Error("Smart-contract payout splits are not supported for Pool 4 sponsorship grants");
  }
  const shareBps = Math.trunc(args.contractShareBps);
  if (!Number.isFinite(shareBps) || shareBps < 1 || shareBps > 10_000) {
    throw new Error("Contract split percentage must be between 0.01% (1 bps) and 100% (10,000 bps)");
  }
  const targetTrimmed = args.contractRecipient.trim();
  if (!targetTrimmed) {
    throw new Error("Enter a smart contract recipient address (fort1...) for the split delivery");
  }
  const targetBytes = encodeBytes32(targetTrimmed);
  const targetHex = bytesToHex(targetBytes, true).toLowerCase();
  if (targetHex === ZERO_BYTES32_HEX) {
    throw new Error("Smart contract split recipient cannot be the zero address");
  }
  if (targetHex === L1_PRECOMPILE_HEX) {
    throw new Error("Smart contract split recipient cannot be the L1 precompile");
  }
  if (args.daoContract) {
    const daoHex = bytesToHex(encodeBytes32(args.daoContract), true).toLowerCase();
    if (targetHex === daoHex) {
      throw new Error("Smart contract split recipient cannot be FortitudeGrantsDAO itself");
    }
  }
  const calldataClean = (args.contractCalldataHex ?? "").trim();
  const splitData = calldataClean && calldataClean !== "0x" ? hexToBytes(calldataClean) : new Uint8Array(0);
  if (splitData.length > 256) {
    throw new Error("Contract split calldata cannot exceed 256 bytes");
  }
  if (
    splitData.length >= 4 &&
    splitData[0] === 0 &&
    splitData[1] === 0 &&
    splitData[2] === 0 &&
    splitData[3] === 0
  ) {
    throw new Error("Contract split calldata cannot target the zero (init) selector 0x00000000");
  }

  const specHash = args.specHashHex
    ? encodeBytes32(args.specHashHex)
    : encodeBytes32(sha3Hex(`${args.title}\n${args.specUri}`));

  const payload = concatBytes(
    fip4Selector(
      "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)"
    ),
    encodeU8(args.poolId),
    encodeString(args.title.trim()),
    encodeString(args.specUri.trim()),
    specHash,
    encodeU128Le(args.requestedAmountWei),
    encodeU16Le(args.upfrontBps),
    encodeU64Le(args.cliffDurationMs),
    encodeU64Le(args.vestingDurationMs),
    encodeU8(args.milestoneCount),
    new Uint8Array(32),
    encodeU128Le(0n),
    encodeU128Le(0n),
    targetBytes,
    encodeU16Le(shareBps),
    encodeBytes(splitData)
  );
  return bytesToHex(payload, true);
}

export function encodeCastVoteCalldata(proposalId: number, choice: 1 | 2 | 3): string {
  return bytesToHex(
    concatBytes(fip4Selector("castVote(u64,u8)"), encodeU64Le(proposalId), encodeU8(choice)),
    true
  );
}

export function encodeSimpleProposalActionCalldata(
  sig:
    | "queueProposal(u64)"
    | "vetoProposal(u64)"
    | "finalizeAndAward(u64)"
    | "expireProposal(u64)"
    | "approveMilestone(u64)"
    | "challengeMilestone(u64)"
    | "finalizeMilestone(u64)"
    | "reclaimExpiredGrant(u64)",
  proposalId: number
): string {
  return bytesToHex(concatBytes(fip4Selector(sig), encodeU64Le(proposalId)), true);
}

/**
 * Encodes `claimGrantVested(u64,uint128,bytes)` (`PRIVACY-001` / `FIP-115` / `FIP-118` / `FIP-120`).
 *
 * - When `walletPart > 0` (standard 0% split or partial `< 100%` contract split): embeds a 1,813B
 *   zero placeholder at byte offset 30 paired with a Honeypot `fip115_sealed` `payout_slots` entry
 *   sized strictly to `walletPart` (NOT total `amountWei`).
 * - When `walletPart === 0` (`contractShareBps === 10000`, 100% smart contract delivery): passes
 *   empty `sealedEnvelope` (`0x0000` length prefix) and `payoutSlots: undefined`, matching
 *   `FortitudeGrantsDAO.for::_disburseGrant`.
 */
export function encodeClaimGrantVestedCalldata(
  proposalId: number,
  amountWei: bigint,
  contractShareBps = 0
): {
  dataHex: string;
  walletPart: bigint;
  contractPart: bigint;
  payoutSlots?: [
    {
      byte_offset: number;
      encoding: "fip115_sealed";
      amount_base_units: string;
      memo: string;
    },
  ];
} {
  if (amountWei <= 0n || amountWei >= 1n << 128n) {
    throw new Error("Claim amount must be a positive uint128 value");
  }
  const { walletPart, contractPart } = computeSplitPayout(amountWei, contractShareBps);
  if (walletPart === 0n) {
    const payload = concatBytes(
      fip4Selector("claimGrantVested(u64,uint128,bytes)"),
      encodeU64Le(proposalId),
      encodeU128Le(amountWei),
      encodeBytes(new Uint8Array(0))
    );
    return {
      dataHex: bytesToHex(payload, true),
      walletPart,
      contractPart,
      payoutSlots: undefined,
    };
  }
  const placeholderEnvelope = new Uint8Array(SEALED_ENVELOPE_BYTES);
  const payload = concatBytes(
    fip4Selector("claimGrantVested(u64,uint128,bytes)"),
    encodeU64Le(proposalId),
    encodeU128Le(amountWei),
    encodeBytes(placeholderEnvelope)
  );
  return {
    dataHex: bytesToHex(payload, true),
    walletPart,
    contractPart,
    payoutSlots: [
      {
        byte_offset: 4 + 8 + 16 + 2,
        encoding: "fip115_sealed",
        amount_base_units: walletPart.toString(),
        memo: `FIP-116 Grant #${proposalId}`,
      },
    ],
  };
}

export function encodeFundPoolCalldata(poolId: PoolId): string {
  return bytesToHex(concatBytes(fip4Selector("fundPool(u8)"), encodeU8(poolId)), true);
}

export function encodeReclaimSponsorshipCalldata(targetContract: string): string {
  return bytesToHex(
    concatBytes(fip4Selector("reclaimExpiredSponsorship(bytes32)"), encodeBytes32(targetContract)),
    true
  );
}

export function encodeEnablePermissionlessCalldata(): string {
  return bytesToHex(fip4Selector("enablePermissionlessDaoMode()"), true);
}

export function encodeSetModeratorCalldata(
  accountTag40: string,
  enabled: boolean,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setModerator(tag40,bool)"),
      requireNonZeroTag40(accountTag40, "moderator tag40", chainId, daoContract),
      encodeBool(enabled)
    ),
    true
  );
}

export function encodeSetProposalBlacklistCalldata(
  accountTag40: string,
  blacklisted: boolean,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setProposalBlacklist(tag40,bool)"),
      requireNonZeroTag40(accountTag40, "participant tag40", chainId, daoContract),
      encodeBool(blacklisted)
    ),
    true
  );
}

export function encodeSetDisplayAddrProposalBlacklistCalldata(
  fortAddressOrBytes32: string,
  blacklisted: boolean
): string {
  const bytes = fortAddressOrBytes32.trim().toLowerCase().startsWith("fort1")
    ? decodeFortAddress(fortAddressOrBytes32)
    : encodeBytes32(fortAddressOrBytes32);
  return bytesToHex(
    concatBytes(
      fip4Selector("setDisplayAddrProposalBlacklist(bytes32,bool)"),
      bytes,
      encodeBool(blacklisted)
    ),
    true
  );
}

// ============================================================================
// Live Chain + Contract Reader (Strict Live Data, No Dummy Preview Fixtures)
// ============================================================================

function bytes32HexToFortAddress(hex: string): string {
  if (!hex || hex.toLowerCase() === ZERO_BYTES32_HEX) return "";
  try {
    return encodeFortAddress(hexToBytes(hex));
  } catch {
    return "";
  }
}

export async function fetchBootstrapActionsRange(
  chainId: NetworkId,
  daoContract: string,
  startId: number,
  endId: number
): Promise<BootstrapActionRecord[]> {
  const outList: BootstrapActionRecord[] = [];
  if (!daoContract || endId < 1 || startId > endId) return outList;
  const lo = Math.max(1, startId);
  for (let aid = endId; aid >= lo; aid--) {
    try {
      const [actOut, discOut] = await Promise.all([
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getBootstrapAction(u64)"), encodeU64Le(aid))
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getBootstrapActionDisclosure(u64)"), encodeU64Le(aid))
        ),
      ]);
      const ar = new Fip4Reader(actOut);
      const kind = ar.readU8() as BootstrapActionKind;
      const state = ar.readU8() as BootstrapActionState;
      if (kind < 1 || state < 1) continue;
      const targetId = Number(ar.readU64());
      const targetTag = ar.readTag40Base36();
      const amount = ar.readU128();
      const scheduledAt = Number(ar.readU64());
      const executeAfter = Number(ar.readU64());
      const expiresAt = Number(ar.readU64());
      const vetoWeight = ar.readU64();
      const snapshotPower = ar.readU64();
      const alive = ar.readBool();

      const dr = new Fip4Reader(discOut);
      const targetName = dr.readString();
      const reason = dr.readString();
      const rationaleUrl = dr.readString();
      const rationaleHash = dr.readBytes32Hex();

      outList.push({
        id: aid,
        kind,
        state,
        targetId,
        targetTag,
        amount,
        scheduledAt,
        executeAfter,
        expiresAt,
        vetoWeight,
        snapshotPower,
        alive,
        targetName,
        reason,
        rationaleUrl,
        rationaleHash,
      });
    } catch {
      // Isolate individual bootstrap action read failures
    }
  }
  return outList;
}

export async function fetchDaoSnapshot(
  chainId: NetworkId,
  daoContract: string
): Promise<DaoStateSnapshot> {
  const net = NETWORKS[chainId];
  let blockHeight = 0;
  let blockTimestampMs = Date.now();
  let protocolVersion = 18;
  let activeValidators = 4;
  let totalValidators = 4;
  let quorumThreshold = 3;
  let genesisHash = net.defaultGenesisHash;
  let supplySnapshot: DaoStateSnapshot["supplySnapshot"] = undefined;

  if (!net.live) {
    return buildEmptySnapshot(
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      supplySnapshot,
      daoContract
    );
  }

  try {
    const [statusRes, supplyRes] = await Promise.all([
      fetchRpc(chainId, "/status"),
      fetchRpc(chainId, "/supply").catch(() => null),
    ]);
    if (statusRes.ok) {
      const st = (await statusRes.json()) as Record<string, unknown>;
      blockHeight = Number(st.finalized_height ?? st.height ?? st.block_height ?? 0);
      if (typeof st.genesis_hash === "string" && st.genesis_hash.length === 64) {
        genesisHash = st.genesis_hash;
      }
      if (typeof st.timestamp_ms === "number" && st.timestamp_ms > 0) {
        blockTimestampMs = st.timestamp_ms;
      }
      if (typeof st.protocol_version === "number" && st.protocol_version > 0) {
        protocolVersion = st.protocol_version;
      }
      if (typeof st.active_validators === "number") {
        activeValidators = st.active_validators;
      }
      if (Array.isArray(st.trusted_validators) && st.trusted_validators.length > 0) {
        totalValidators = st.trusted_validators.length;
      }
      if (typeof st.quorum_threshold === "number") {
        quorumThreshold = st.quorum_threshold;
      }
      if (blockHeight > 0 && !(typeof st.timestamp_ms === "number" && st.timestamp_ms > 0)) {
        const hdrTs = await fetchBlockHeaderTimestamp(chainId, blockHeight);
        if (hdrTs !== null) blockTimestampMs = hdrTs;
      }
    }
    if (supplyRes && supplyRes.ok) {
      const sup = (await supplyRes.json()) as {
        snapshot?: Record<string, string>;
        invariants_ok?: boolean;
      };
      if (sup.snapshot) {
        supplySnapshot = {
          totalEmitted: BigInt(sup.snapshot.total_emitted || "0"),
          issuedNetOfBurns: BigInt(
            sup.snapshot.issued_net_of_burns || sup.snapshot.total_emitted || "0"
          ),
          totalBaseFeeBurned: BigInt(sup.snapshot.total_base_fee_burned || "0"),
          totalContractCustody: BigInt(sup.snapshot.total_contract_custody || "0"),
          grexieEmitted: BigInt(sup.snapshot.grexie_treasury_emitted || "0"),
          ecosystemEmitted: BigInt(sup.snapshot.ecosystem_grants_emitted || "0"),
          communityEmitted: BigInt(sup.snapshot.community_adoption_emitted || "0"),
          securityEmitted: BigInt(sup.snapshot.security_research_emitted || "0"),
          sponsoredEmitted: BigInt(sup.snapshot.sponsored_transactions_emitted || "0"),
          invariantsOk: Boolean(sup.invariants_ok),
        };
      }
    }
  } catch (e: unknown) {
    console.error("[grants:rpc] fetchDaoStatus failed", { chainId, ...formatErrorDetails(e) });
  }

  if (!daoContract) {
    return buildEmptySnapshot(
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      supplySnapshot
    );
  }

  try {
    const [
      curAuthOut,
      authOut,
      bootOut,
      sunsetOut,
      bootRetOut,
      bootCntOut,
      vpOut,
      tlOut,
      qOut,
      appOut,
      totPowOut,
      partCntOut,
      propCntOut,
      custodyOut,
      bondOut,
      aliasRegOut,
      bountyProxyOut,
      authRegOut,
      implOut,
      pendImplOut,
      frozenOut,
    ] = await Promise.all([
      callContractView(chainId, daoContract, fip4Selector("currentGrantAuthority()")).catch(
        () => null
      ),
      callContractView(chainId, daoContract, fip4Selector("grantAuthority()")),
      callContractView(chainId, daoContract, fip4Selector("bootstrapMode()")),
      callContractView(chainId, daoContract, fip4Selector("bootstrapSunsetMs()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("bootstrapRetired()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("bootstrapActionCount()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("votingPeriodMs()")),
      callContractView(chainId, daoContract, fip4Selector("timelockMs()")),
      callContractView(chainId, daoContract, fip4Selector("quorumBps()")),
      callContractView(chainId, daoContract, fip4Selector("approvalBps()")),
      callContractView(chainId, daoContract, fip4Selector("totalActiveVotingPower()")),
      callContractView(chainId, daoContract, fip4Selector("participantCount()")),
      callContractView(chainId, daoContract, fip4Selector("proposalCount()")),
      callContractView(chainId, daoContract, fip4Selector("getCustodyAccounting()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("bondEscrow()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("aliasRegistry()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("bugBountyProxy()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("authorityRegistry()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("implementation()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("pendingImplementation()")).catch(
        () => null
      ),
      callContractView(chainId, daoContract, fip4Selector("isFrozen()")).catch(() => null),
    ]);

    const grantAuthority =
      curAuthOut && curAuthOut.length >= 40
        ? new Fip4Reader(curAuthOut).readTag40Base36()
        : new Fip4Reader(authOut).readTag40Base36();
    const bugBountyProxy =
      (bountyProxyOut && bountyProxyOut.length >= 32
        ? bytes32HexToFortAddress(new Fip4Reader(bountyProxyOut).readBytes32Hex())
        : "") || BUG_BOUNTY_PROXY_ADDRESS[chainId];
    const authorityRegistry =
      (authRegOut && authRegOut.length >= 32
        ? bytes32HexToFortAddress(new Fip4Reader(authRegOut).readBytes32Hex())
        : "") || AUTHORITY_REGISTRY_ADDRESS[chainId];
    const bootstrapMode = new Fip4Reader(bootOut).readBool();
    const bootstrapSunsetMs =
      sunsetOut && sunsetOut.length >= 8
        ? Number(new Fip4Reader(sunsetOut).readU64())
        : undefined;
    const bootstrapRetired =
      bootRetOut && bootRetOut.length >= 1 ? new Fip4Reader(bootRetOut).readBool() : undefined;
    const bootstrapActionCount =
      bootCntOut && bootCntOut.length >= 8
        ? Number(new Fip4Reader(bootCntOut).readU64())
        : 0;
    const votingPeriodMs = Number(new Fip4Reader(vpOut).readU64());
    const timelockMs = Number(new Fip4Reader(tlOut).readU64());
    const quorumBps = new Fip4Reader(qOut).readU16();
    const approvalBps = new Fip4Reader(appOut).readU16();
    const totalActiveVotingPower = new Fip4Reader(totPowOut).readU128();
    const participantCount = Number(new Fip4Reader(partCntOut).readU64());
    const proposalCount = Number(new Fip4Reader(propCntOut).readU64());

    let custodyAccounting: CustodyAccounting | undefined = undefined;
    if (custodyOut && custodyOut.length >= 64) {
      const cr = new Fip4Reader(custodyOut);
      custodyAccounting = {
        totalCustody: cr.readU128(),
        poolsAvailableSum: cr.readU128(),
        grantEscrow: cr.readU128(),
        bondEscrow: cr.readU128(),
      };
    }
    const bondEscrow =
      bondOut && bondOut.length >= 16
        ? new Fip4Reader(bondOut).readU128()
        : custodyAccounting?.bondEscrow;
    const aliasRegistry =
      aliasRegOut && aliasRegOut.length >= 32
        ? bytes32HexToFortAddress(new Fip4Reader(aliasRegOut).readBytes32Hex())
        : "";
    let proxyStatus: DaoProxyStatus | undefined = undefined;
    if (implOut && implOut.length >= 32) {
      const implementationHex = new Fip4Reader(implOut).readBytes32Hex();
      const pendingImplementationHex =
        pendImplOut && pendImplOut.length >= 32
          ? new Fip4Reader(pendImplOut).readBytes32Hex()
          : ZERO_BYTES32_HEX;
      const isFrozen =
        frozenOut && frozenOut.length >= 1 ? new Fip4Reader(frozenOut).readBool() : false;
      proxyStatus = {
        implementation: bytes32HexToFortAddress(implementationHex),
        implementationHex,
        pendingImplementation: bytes32HexToFortAddress(pendingImplementationHex),
        pendingImplementationHex,
        isFrozen,
      };
    }

    // Fetch all 4 ring-fenced pool accounting records + live unclaimed FIP-101 vesting
    // (applying Pool 3's 70% DAO Audits / 30% Bug Bounty host split per FIP-120)
    const vestingGenesisMs = net.vestingGenesisMs;
    const pools = {} as Record<PoolId, PoolAccounting>;
    let grexieUnclaimedVesting = 0n;
    let grexieVestingReleased: bigint | undefined = undefined;
    let bugBountyUnclaimedVesting = 0n;
    let bugBountyVestingReleased: bigint | undefined = undefined;
    let bugBountyTotalVested: bigint | undefined = undefined;
    await Promise.all([
      ...([1, 2, 3, 4] as PoolId[]).map(async (pid) => {
        const poolMeta = DAO_POOLS.find((p) => p.id === pid);
        const vestingAddr =
          chainId === 4134 ? poolMeta?.vestingAddress4134 : poolMeta?.vestingAddress4314;
        const [out, claimableOut] = await Promise.all([
          callContractView(
            chainId,
            daoContract,
            concatBytes(fip4Selector("getPoolAccounting(u8)"), encodeU8(pid))
          ),
          vestingAddr
            ? callContractView(chainId, vestingAddr, VESTING_CLAIMABLE_SELECTOR).catch(
                () => new Uint8Array(0)
              )
            : Promise.resolve(new Uint8Array(0)),
        ]);
        const r = new Fip4Reader(out);
        const inContractAvailable = r.readU128();
        const allocated = r.readU128();
        const claimed = r.readU128();
        const quarterlyCap = r.readU128();
        const quarterSpent = r.readU128();
        const rawUnclaimedVesting =
          claimableOut.length >= 16 ? new Fip4Reader(claimableOut).readU128() : 0n;
        let unclaimedVesting = rawUnclaimedVesting;
        if (pid === 3) {
          const split = splitPool3Release(rawUnclaimedVesting);
          unclaimedVesting = split.auditsShare;
          bugBountyUnclaimedVesting = split.bountyShare;
          if (vestingGenesisMs && blockTimestampMs >= vestingGenesisMs) {
            const bCum = computeBugBountyVested(vestingGenesisMs, blockTimestampMs);
            bugBountyTotalVested = bCum;
            bugBountyVestingReleased = bCum > split.bountyShare ? bCum - split.bountyShare : 0n;
          }
        }
        const available = inContractAvailable + unclaimedVesting;
        const totalVested = available + allocated + claimed;
        const vestingReleased =
          vestingGenesisMs && blockTimestampMs >= vestingGenesisMs
            ? (() => {
                const cum = computeDaoPoolVested(pid, vestingGenesisMs, blockTimestampMs);
                return cum > unclaimedVesting ? cum - unclaimedVesting : 0n;
              })()
            : undefined;
        pools[pid] = {
          poolId: pid,
          available,
          inContractAvailable,
          unclaimedVesting,
          totalVested,
          vestingReleased,
          allocated,
          claimed,
          quarterlyCap,
          quarterSpent,
        };
      }),
      (async () => {
        const grexieAddr = GREXIE_VESTING_ADDRESS[chainId];
        if (!grexieAddr) return;
        try {
          const out = await callContractView(chainId, grexieAddr, VESTING_CLAIMABLE_SELECTOR);
          if (out.length >= 16) {
            grexieUnclaimedVesting = new Fip4Reader(out).readU128();
            if (vestingGenesisMs && blockTimestampMs >= vestingGenesisMs) {
              const cum = computeFip101Vested(0, vestingGenesisMs, blockTimestampMs);
              grexieVestingReleased =
                cum > grexieUnclaimedVesting ? cum - grexieUnclaimedVesting : 0n;
            }
          }
        } catch {
          // Leave 0n if Role 0 vesting contract is unavailable
        }
      })(),
    ]);

    // `[DAO-004]` Fetch participants with per-item error isolation
    const partLimit = Math.min(participantCount, 64);
    const participants: ParticipantRecord[] = [];
    const handleByTag = new Map<string, string>();
    for (let i = 0; i < partLimit; i++) {
      try {
        const tagOut = await callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("participantAt(u64)"), encodeU64Le(i))
        );
        const tagBytes40 = new Fip4Reader(tagOut).readTag40Bytes();
        const tag = encodeTag40Base36(tagBytes40);
        const infoOut = await callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getParticipant(tag40)"), tagBytes40)
        );
        const r = new Fip4Reader(infoOut);
        const rec: ParticipantRecord = {
          callerTag: tag,
          registered: r.readBool(),
          handle: r.readString(),
          profileUri: r.readString(),
          spendPk: r.readBytes32Hex(),
          registeredAt: Number(r.readU64()),
          validatorBps: r.readU16(),
          storageUnits: Number(r.readU64()),
          granteeBps: r.readU16(),
          reviewerBps: r.readU16(),
          votingPower: r.readU128(),
          fraudSlashed: r.readBool(),
        };
        participants.push(rec);
        handleByTag.set(tag.toLowerCase(), rec.handle);
      } catch {
        // Isolate individual participant RPC failures
      }
    }

    // Fetch latest 50 proposals (including poolId == 0 upgrades/freezes/disputes/bounty top-ups) & latest 30 bootstrap actions
    const [{ proposals, sponsoredContracts }, bootstrapActions] = await Promise.all([
      fetchProposalsRange(
        chainId,
        daoContract,
        Math.max(1, proposalCount - 49),
        proposalCount,
        handleByTag,
        proxyStatus,
        bugBountyProxy
      ),
      bootstrapActionCount > 0
        ? fetchBootstrapActionsRange(
            chainId,
            daoContract,
            Math.max(1, bootstrapActionCount - 29),
            bootstrapActionCount
          )
        : Promise.resolve([]),
    ]);

    return {
      isLive: true,
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      daoContract,
      grantAuthority,
      bootstrapMode,
      bootstrapRetired,
      bootstrapSunsetMs,
      bootstrapActionCount,
      bootstrapActions,
      votingPeriodMs,
      timelockMs,
      quorumBps,
      approvalBps,
      totalActiveVotingPower,
      totalProposalCount: proposalCount,
      totalParticipantCount: participantCount,
      pools,
      participants,
      proposals,
      sponsoredContracts,
      vestingGenesisMs,
      grexieUnclaimedVesting,
      grexieVestingReleased,
      bugBountyProxy,
      authorityRegistry,
      bugBountyUnclaimedVesting,
      bugBountyVestingReleased,
      bugBountyTotalVested,
      supplySnapshot,
      custodyAccounting,
      bondEscrow,
      aliasRegistry,
      proxyStatus,
    };
  } catch {
    return buildEmptySnapshot(
      chainId,
      blockHeight,
      blockTimestampMs,
      protocolVersion,
      activeValidators,
      totalValidators,
      quorumThreshold,
      genesisHash,
      supplySnapshot,
      daoContract
    );
  }
}

export function buildEmptySnapshot(
  chainId: NetworkId,
  blockHeight = 0,
  nowMs = Date.now(),
  protocolVersion = 18,
  activeValidators = 0,
  totalValidators = 0,
  quorumThreshold = 0,
  genesisHash = "",
  supplySnapshot?: DaoStateSnapshot["supplySnapshot"],
  configuredContract = ""
): DaoStateSnapshot {
  const emptyPool = (poolId: PoolId): PoolAccounting => ({
    poolId,
    available: 0n,
    inContractAvailable: 0n,
    unclaimedVesting: 0n,
    totalVested: 0n,
    allocated: 0n,
    claimed: 0n,
    quarterlyCap: 0n,
    quarterSpent: 0n,
  });

  return {
    isLive: false,
    chainId,
    blockHeight,
    blockTimestampMs: nowMs,
    protocolVersion,
    activeValidators,
    totalValidators,
    quorumThreshold,
    genesisHash: genesisHash || NETWORKS[chainId].defaultGenesisHash,
    daoContract: configuredContract,
    grantAuthority: "",
    bootstrapMode: false,
    bootstrapRetired: false,
    bootstrapActionCount: 0,
    bootstrapActions: [],
    votingPeriodMs: 0,
    timelockMs: 0,
    quorumBps: 0,
    approvalBps: 0,
    totalActiveVotingPower: 0n,
    totalProposalCount: 0,
    totalParticipantCount: 0,
    pools: {
      1: emptyPool(1),
      2: emptyPool(2),
      3: emptyPool(3),
      4: emptyPool(4),
    },
    participants: [],
    proposals: [],
    sponsoredContracts: [],
    supplySnapshot,
  };
}

/**
 * `[DAO-004]` Fetches an inclusive descending range `[startPid..=endPid]` of proposals
 * (Pools 1..=4 grant proposals AND Pool 0 governance/upgrade/freeze/dispute proposals) with
 * per-proposal error isolation and full `v0.9.5` tally/status/upgrade/bond views.
 */
export async function fetchProposalsRange(
  chainId: NetworkId,
  daoContract: string,
  startPid: number,
  endPid: number,
  handleByTag?: Map<string, string>,
  proxyStatus?: DaoProxyStatus,
  bugBountyProxyAddress?: string
): Promise<{ proposals: GrantProposal[]; sponsoredContracts: SponsoredContractEntry[] }> {
  const effectiveBountyProxy = (
    bugBountyProxyAddress ||
    BUG_BOUNTY_PROXY_ADDRESS[chainId] ||
    ""
  ).toLowerCase();
  const proposals: GrantProposal[] = [];
  const sponsoredContracts: SponsoredContractEntry[] = [];
  const seenSponsored = new Set<string>();
  const disputeParentByDisputeId = new Map<number, number>();
  if (!daoContract || endPid < 1 || startPid > endPid) {
    return { proposals, sponsoredContracts };
  }
  const lo = Math.max(1, startPid);
  for (let pid = endPid; pid >= lo; pid--) {
    try {
      const idLe = encodeU64Le(pid);
      const [pOut, vOut, vtOut, tallyOut, gsOut] = await Promise.all([
        callContractView(chainId, daoContract, concatBytes(fip4Selector("getProposal(u64)"), idLe)),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVesting(u64)"), idLe)
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVotes(u64)"), idLe)
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalTally(u64)"), idLe)
        ).catch(() => null),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getGrantStatus(u64)"), idLe)
        ).catch(() => null),
      ]);
      const pr = new Fip4Reader(pOut);
      const vr = new Fip4Reader(vOut);
      const vtr = new Fip4Reader(vtOut);

      const poolId = pr.readU8() as ProposalPoolId;
      const status = pr.readU8();
      if (poolId > 4 || status === 0) continue;
      const applicant = pr.readTag40Base36();
      const recipient = pr.readTag40Base36();
      const rawTitle = pr.readString();
      const specUri = pr.readString();
      const specHash = pr.readBytes32Hex();
      const requestedAmount = pr.readU128();
      const claimedAmount = pr.readU128();

      let tally: ProposalTallyInfo | undefined = undefined;
      if (tallyOut && tallyOut.length >= 58) {
        const tr = new Fip4Reader(tallyOut);
        tally = {
          snapDone: tr.readBool(),
          tallyDone: tr.readBool(),
          allEffPower: tr.readU64(),
          nonGrexieEffPower: tr.readU64(),
          allCap: tr.readU64(),
          yesWeight: tr.readU64(),
          noWeight: tr.readU64(),
          abstainWeight: tr.readU64(),
          voteCount: Number(tr.readU64()),
        };
      }

      let grantStatus: GrantStatusInfo | undefined = undefined;
      if (gsOut && gsOut.length >= 51) {
        const gr = new Fip4Reader(gsOut);
        grantStatus = {
          isExpired: gr.readBool(),
          renewedVetoEndsAt: Number(gr.readU64()),
          grantClosed: gr.readBool(),
          frozenClaimable: gr.readU128(),
          clawbackDeadline: Number(gr.readU64()),
          activeDisputeId: Number(gr.readU64()),
          pendingRevokeBootId: Number(gr.readU64()),
          revokeFrozen: gr.readBool(),
        };
        if (grantStatus.activeDisputeId > 0) {
          disputeParentByDisputeId.set(grantStatus.activeDisputeId, pid);
        }
      }

      let pendingUpgradeCodeHash: string | undefined = undefined;
      let govKindHint: GovernanceProposalKindHint | undefined = undefined;
      let govTargetAddress: string | undefined = undefined;
      let requiredChallengeBond: bigint | undefined = undefined;
      let contractSplit: ProposalContractSplit | undefined = undefined;

      if (poolId === 0) {
        const targetRawHex = extractRawTag32Hex(applicant);
        if (targetRawHex) {
          govTargetAddress = bytes32HexToFortAddress(targetRawHex);
        }
        const chOut = await callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("pendingUpgradeCodeHash(u64)"), idLe)
        ).catch(() => null);
        if (chOut && chOut.length >= 32) {
          const chHex = new Fip4Reader(chOut).readBytes32Hex();
          if (chHex.toLowerCase() !== ZERO_BYTES32_HEX) {
            pendingUpgradeCodeHash = chHex;
          }
        }
        const implHex = proxyStatus?.implementationHex?.toLowerCase();
        const pendHex = proxyStatus?.pendingImplementationHex?.toLowerCase();
        const tgtLow = targetRawHex?.toLowerCase();
        const isBountyTarget = Boolean(
          govTargetAddress &&
            effectiveBountyProxy &&
            govTargetAddress.toLowerCase() === effectiveBountyProxy
        );
        if (isBountyTarget || requestedAmount > 0n) {
          govKindHint = "bounty_top_up";
        } else if (tgtLow && implHex && implHex !== ZERO_BYTES32_HEX && tgtLow === implHex) {
          govKindHint = "freeze";
        } else if (
          pendingUpgradeCodeHash ||
          (tgtLow && pendHex && pendHex !== ZERO_BYTES32_HEX && tgtLow === pendHex)
        ) {
          govKindHint = "upgrade";
        } else {
          govKindHint = "governance";
        }
      } else if (poolId !== 4) {
        const [bondOut, splitOut] = await Promise.all([
          status === 3
            ? callContractView(
                chainId,
                daoContract,
                concatBytes(fip4Selector("requiredChallengeBond(u64)"), idLe)
              ).catch(() => null)
            : Promise.resolve(null),
          callContractView(
            chainId,
            daoContract,
            concatBytes(fip4Selector("getProposalContractSplit(u64)"), idLe)
          ).catch(() => null),
        ]);
        if (bondOut && bondOut.length >= 16) {
          requiredChallengeBond = new Fip4Reader(bondOut).readU128();
        }
        if (splitOut && splitOut.length >= 36) {
          try {
            const sr = new Fip4Reader(splitOut);
            const targetHex = sr.readBytes32Hex();
            const shareBps = sr.readU16();
            const calldataBytes = sr.readBytes();
            if (shareBps > 0 && targetHex.toLowerCase() !== ZERO_BYTES32_HEX) {
              contractSplit = {
                targetContract: bytes32HexToFortAddress(targetHex) || targetHex,
                shareBps,
                calldataHex: bytesToHex(calldataBytes, true),
              };
            }
          } catch {
            // Ignore malformed split response on older nodes
          }
        }
      }

      const fallbackTitle =
        poolId === 0
          ? govKindHint === "bounty_top_up"
            ? `Fortitude Bounty Top-Up Proposal #${pid}`
            : govKindHint === "freeze"
              ? `DAO Implementation Freeze Proposal #${pid}`
              : govKindHint === "upgrade"
                ? `DAO Proxy Upgrade Proposal #${pid}`
                : `DAO Governance Proposal #${pid}`
          : `Grant Proposal #${pid}`;

      const rawYes = vtr.readU128();
      const rawNo = vtr.readU128();
      const rawAbstain = vtr.readU128();
      const rawVeto = vtr.readU128();
      const rawVoterCount = vtr.readU32();

      const prop: GrantProposal = {
        id: pid,
        poolId,
        status,
        applicant,
        recipient,
        applicantHandle: handleByTag?.get(applicant.toLowerCase()),
        title: rawTitle || fallbackTitle,
        specUri,
        specHash,
        requestedAmount,
        claimedAmount,
        upfrontBps: vr.readU16(),
        cliffDurationMs: Number(vr.readU64()),
        vestingDurationMs: Number(vr.readU64()),
        milestoneCount: vr.readU8(),
        approvedMilestones: vr.readU8(),
        createdAt: Number(vr.readU64()),
        votingEndsAt: Number(vr.readU64()),
        timelockEta: Number(vr.readU64()),
        vestingStartAt: Number(vr.readU64()),
        claimableNow: vr.readU128(),
        yesWeight: tally?.tallyDone ? tally.yesWeight : rawYes,
        noWeight: tally?.tallyDone ? tally.noWeight : rawNo,
        abstainWeight: tally?.tallyDone ? tally.abstainWeight : rawAbstain,
        vetoWeight: rawVeto,
        voterCount: rawVoterCount,
        contractSplit,
        tally,
        grantStatus,
        isExpired: grantStatus?.isExpired ?? false,
        requiredChallengeBond,
        pendingUpgradeCodeHash,
        govKindHint,
        govTargetAddress,
      };

      if (poolId === 4) {
        try {
          const spOut = await callContractView(
            chainId,
            daoContract,
            concatBytes(fip4Selector("getProposalSponsorship(u64)"), idLe)
          );
          const sr = new Fip4Reader(spOut);
          const scHex = sr.readBytes32Hex();
          prop.sponsoredContract = encodeFortAddress(hexToBytes(scHex));
          prop.maxFeePerTx = sr.readU128();
          prop.maxSpendPerEpoch = sr.readU128();

          if (!/^0x0+$/.test(scHex) && !seenSponsored.has(scHex)) {
            seenSponsored.add(scHex);
            const scOut = await callContractView(
              chainId,
              daoContract,
              concatBytes(fip4Selector("getSponsoredContract(bytes32)"), hexToBytes(scHex))
            );
            const scr = new Fip4Reader(scOut);
            sponsoredContracts.push({
              targetContract: prop.sponsoredContract,
              active: scr.readBool(),
              proposalId: Number(scr.readU64()),
              projectTitle: prop.title,
              approvedAllocation: scr.readU128(),
              spentAmount: scr.readU128(),
              maxFeePerTx: scr.readU128(),
              maxSpendPerEpoch: scr.readU128(),
              expiresAt: Number(scr.readU64()),
            });
          }
        } catch {
          // Keep core proposal visible even if Pool 4 auxiliary view fails
        }
      }

      proposals.push(prop);
    } catch {
      // Isolate individual proposal RPC failures
    }
  }

  // Cross-link Cycle 2 milestone dispute proposals (k == 3) discovered from parent grants
  for (const prop of proposals) {
    const parentGrantId = disputeParentByDisputeId.get(prop.id);
    if (parentGrantId !== undefined && prop.poolId === 0) {
      prop.govKindHint = "milestone_dispute";
      prop.disputeParentGrantId = parentGrantId;
      if (prop.title === `DAO Governance Proposal #${prop.id}`) {
        prop.title = `Milestone Dispute for Grant #${parentGrantId} (Proposal #${prop.id})`;
      }
    }
  }

  return { proposals, sponsoredContracts };
}

export interface TxReceiptResult {
  success: boolean;
  status: string;
  blockHeight?: number;
}

/**
 * Polls `/rpc/receipt/<txHash>` briefly after wallet broadcast so on-chain contract
 * reverts surface immediately in the UI instead of silently showing a green "submitted" banner.
 */
export async function waitForTxReceipt(
  chainId: NetworkId,
  txHash: string,
  timeoutMs = 15_000
): Promise<TxReceiptResult | null> {
  const clean = txHash.trim().replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) return null;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetchRpc(chainId, `/receipt/0x${clean}`);
      if (res.ok) {
        const data = (await res.json()) as {
          success?: boolean;
          status?: string;
          block_height?: number;
        };
        if (typeof data.success === "boolean") {
          return {
            success: data.success,
            status:
              typeof data.status === "string"
                ? data.status
                : data.success
                  ? "Success"
                  : "Reverted",
            blockHeight: typeof data.block_height === "number" ? data.block_height : undefined,
          };
        }
      }
    } catch {
      // Transient network error: retry until deadline
    }
    await new Promise((resolve) => setTimeout(resolve, 700));
  }
  return null;
}
