/**
 * Fortitude Grants DAO RPC Client & FIP-4 Transaction Calldata Builders.
 *
 * Reads live state directly from Fortitude RPC (`/rpc` proxied by the Solid server to
 * Maranaia Chain 4314 or Mainnet Chain 4134) via `POST /call`, `GET /status`, and `GET /supply`.
 * Never holds private keys; every mutation produces exact FIP-4 calldata sent to Honeypot.
 */

import { formatErrorDetails } from "../analytics/consoleSanitizer";
import {
  Fip4Reader,
  ML_DSA_65_PUBKEY_LEN,
  ML_DSA_65_SIG_LEN,
  bytesToHex,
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
  encodeU16Le,
  encodeU32Le,
  encodeU64Le,
  encodeU8,
  encodeU128Le,
  extractRawTag32Hex,
  normalizeTag40Str,
  SEALED_ENVELOPE_BYTES,
  fip4Selector,
  hexToBytes,
  parseAndValidateForts3,
  sha3Hex,
  verifyTag40NonZero,
} from "../codec/fip4";
import {
  DAO_POOLS,
  type DaoStateSnapshot,
  type GrantProposal,
  GREXIE_VESTING_ADDRESS,
  NETWORKS,
  type NetworkId,
  type ParticipantRecord,
  type PoolAccounting,
  type PoolId,
  type SponsoredContractEntry,
} from "./types";

/** Exact FIP-101 TreasuryVesting.claimable() selector (`0x30792662`). */
const VESTING_CLAIMABLE_SELECTOR = hexToBytes("0x30792662");
const FORT_UNIT_WEI = 10n ** 18n;
const FIP101_TERM_MS_10Y = 315_360_000_000n;
const FIP101_TERM_MS_20Y = 630_720_000_000n;
const FIP101_CAPS_WEI: Record<0 | 1 | 2 | 3 | 4, bigint> = {
  0: 8_500_000n * FORT_UNIT_WEI,
  1: 15_000_000n * FORT_UNIT_WEI,
  2: 6_000_000n * FORT_UNIT_WEI,
  3: 7_000_000n * FORT_UNIT_WEI,
  4: 2_000_000n * FORT_UNIT_WEI,
};

/**
 * Exact FIP-101 / FIP-116 integer vesting formula matching `fort-state/src/vesting.rs` byte-for-byte.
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
  const initial = cap / 10n;
  return initial + ((cap - initial) * elapsed) / term;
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
    const res = await fetch(rpcUrl(chainId, `/block-header/${height}`), { cache: "no-store" });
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
    console.error("[grants:rpc] fetchBlockHeaderTimestamp failed", { chainId, height, ...formatErrorDetails(e) });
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
    const cumulative = computeFip101Vested(pid, genesisMs, ts);
    const released =
      cur.vestingReleased !== undefined
        ? cur.vestingReleased
        : (() => {
            const prevCum = computeFip101Vested(pid, genesisMs, prev.blockTimestampMs);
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

  return {
    ...prev,
    blockHeight: height,
    blockTimestampMs: ts,
    vestingGenesisMs: genesisMs,
    pools: nextPools,
    grexieUnclaimedVesting,
    grexieVestingReleased,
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

export async function fetchServerConfig(): Promise<{
  daoContracts: Partial<Record<NetworkId, string>>;
}> {
  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (!res.ok) return { daoContracts: {} };
    const data = (await res.json()) as {
      dao_contract_4314?: string;
      dao_contract_4134?: string;
    };
    const daoContracts: Partial<Record<NetworkId, string>> = {};
    if (data.dao_contract_4314) daoContracts[4314] = data.dao_contract_4314;
    if (data.dao_contract_4134) daoContracts[4134] = data.dao_contract_4134;
    return { daoContracts };
  } catch (e: unknown) {
    console.error("[grants:rpc] fetchServerConfig failed", formatErrorDetails(e));
    return { daoContracts: {} };
  }
}

function rpcUrl(chainId: NetworkId, path: string): string {
  const clean = path.startsWith("/") ? path : `/${path}`;
  return chainId === 4134 ? `/rpc${clean}?chain=4134` : `/rpc${clean}`;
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
      const res = await fetch(rpcUrl(chainId, "/call"), {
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
        console.error("[grants:rpc] callContractView failed", { chainId, attempt, ...formatErrorDetails(e) });
        throw e;
      }
      if (attempt === 2) {
        console.error("[grants:rpc] callContractView failed", { chainId, attempt, ...formatErrorDetails(e) });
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
  // When both are ft1... tag40 strings, enforce exact canonical tag40 match (binds chain + contract!)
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
    console.error("[grants:rpc] fetchSponsorAuthToken failed", { chainId, ...formatErrorDetails(e) });
    return null;
  }
}

// ============================================================================
// Exact FIP-4 Write Calldata Builders (Matches FortitudeGrantsDAO.for v0.9.4)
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
    throw new Error(`${label} is required for hardened v0.9.3+ FortitudeGrantsDAO calls`);
  }
  const bytes = hexToBytes(trimmed);
  if (bytes.length === 0) {
    throw new Error(`${label} cannot be empty`);
  }
  return bytes;
}

/**
 * `[DAO-001]` `[DAO-009]` Always encodes hardened v0.9.3+
 * `registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)` with `bytes32(0)`
 * for `fortDisplayAddr` and a mandatory L2 STARK PoP (`callerTagHex`, `zkProofHex`).
 * Fails closed if proofs are omitted (zero legacy v0.8.10 selector fallback).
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

export function encodeSlashValidatorStandingCalldata(
  accountTag40: string,
  chainId?: NetworkId,
  daoContract?: string
): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("slashValidatorStanding(tag40)"),
      requireNonZeroTag40(accountTag40, "accountTag40", chainId, daoContract)
    ),
    true
  );
}

export function encodeProposeGovActionCalldata(args: {
  kind: number;
  targetTag40OrAddr: string;
  validatorBps: number;
  storageUnits: number;
  reviewerBps: number;
  chainId?: NetworkId;
  daoContract?: string;
}): string {
  // For Tier 4 upgrade (k=5) / freeze (k=6), callers may supply a fort1... implementation address
  // which is derived into its contract+chain-bound tag40 for the DAO proxy.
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

export function encodeRenounceGrantAuthorityCalldata(): string {
  return bytesToHex(fip4Selector("renounceGrantAuthority()"), true);
}

export function encodeExecuteGovernanceParamsCalldata(): string {
  return bytesToHex(fip4Selector("executeGovernanceParams()"), true);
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

/**
 * `[DAO-001]` Always encodes hardened v0.9.3+ `bridgePool4ToL1(bytes32,bytes32,bytes,bytes)`
 * requiring full 1,952-byte ML-DSA-65 `sponsorPubkeyHex` (matching canonical
 * `"fort:fip103:sponsor-id:v1:"` derivation of `sponsorIdHex`) and 3,309-byte `sponsorPopSigHex`.
 * Fails closed if proofs are omitted or mismatched (zero legacy v0.8.10 2-arg fallback).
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
      "ML-DSA-65 sponsorPubkeyHex (1,952 bytes) is required for hardened v0.9.3+ bridgePool4ToL1"
    );
  }
  if (!sponsorPopSigHex || !sponsorPopSigHex.trim()) {
    throw new Error(
      "ML-DSA-65 sponsorPopSigHex (3,309 bytes) is required for hardened v0.9.3+ bridgePool4ToL1"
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
 * `[DAO-001]` Always encodes hardened v0.9.3+
 * `updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)` with mandatory L2 STARK PoP.
 * Fails closed if `callerTagHex` or `zkProofHex` is missing.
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
    | "authorityAwardGrant(u64)"
    | "approveMilestone(u64)"
    | "challengeMilestone(u64)",
  proposalId: number
): string {
  return bytesToHex(concatBytes(fip4Selector(sig), encodeU64Le(proposalId)), true);
}

/**
 * Encodes `claimGrantVested(u64,uint128,bytes)` (`PRIVACY-001` / `FIP-115` / `FIP-118`) with a
 * 1,813-byte zero placeholder at byte offset 30 (`selector[4] || id[8] || amount[16] || u16_len(1813)[2]`)
 * paired with a Honeypot `fip115_sealed` `payout_slots` descriptor so Honeypot seals a fresh
 * OS-CSPRNG ML-KEM-1024 shielded output note directly to the connected wallet before signing.
 */
export function encodeClaimGrantVestedCalldata(
  proposalId: number,
  amountWei: bigint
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
  if (amountWei <= 0n || amountWei >= 1n << 128n) {
    throw new Error("Claim amount must be a positive uint128 value");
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
    payoutSlots: [
      {
        byte_offset: 4 + 8 + 16 + 2,
        encoding: "fip115_sealed",
        amount_base_units: amountWei.toString(),
        memo: `FIP-116 Grant #${proposalId}`,
      },
    ],
  };
}

export function encodeSetReputationCalldata(args: {
  accountTagHex: string;
  validatorBps: number;
  storageUnits: number;
  reviewerBps: number;
  chainId?: NetworkId;
  daoContract?: string;
}): string {
  return bytesToHex(
    concatBytes(
      fip4Selector("setReputation(tag40,u16,u64,u16)"),
      requireNonZeroTag40(args.accountTagHex, "participant tag40", args.chainId, args.daoContract),
      encodeU16Le(args.validatorBps),
      encodeU64Le(args.storageUnits),
      encodeU16Le(args.reviewerBps)
    ),
    true
  );
}

export function encodeFundPoolCalldata(poolId: PoolId): string {
  return bytesToHex(concatBytes(fip4Selector("fundPool(u8)"), encodeU8(poolId)), true);
}

export function encodeRevokeGrantCalldata(proposalId: number, fraudSlash: boolean): string {
  return bytesToHex(
    concatBytes(fip4Selector("revokeGrant(u64,bool)"), encodeU64Le(proposalId), encodeBool(fraudSlash)),
    true
  );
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
// Live Chain + Contract Reader (Strict Live Data — No Dummy Preview Fixtures)
// ============================================================================

export async function fetchDaoSnapshot(
  chainId: NetworkId,
  daoContract: string
): Promise<DaoStateSnapshot> {
  const net = NETWORKS[chainId];
  let blockHeight = 0;
  let blockTimestampMs = Date.now();
  let protocolVersion = 17;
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
      fetch(rpcUrl(chainId, "/status"), { cache: "no-store" }),
      fetch(rpcUrl(chainId, "/supply"), { cache: "no-store" }).catch(() => null),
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
    // Offline or RPC unreachable: fall through gracefully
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
      authOut,
      bootOut,
      sunsetOut,
      vpOut,
      tlOut,
      qOut,
      appOut,
      totPowOut,
      partCntOut,
      propCntOut,
    ] = await Promise.all([
      callContractView(chainId, daoContract, fip4Selector("grantAuthority()")),
      callContractView(chainId, daoContract, fip4Selector("bootstrapMode()")),
      callContractView(chainId, daoContract, fip4Selector("bootstrapSunsetMs()")).catch(() => null),
      callContractView(chainId, daoContract, fip4Selector("votingPeriodMs()")),
      callContractView(chainId, daoContract, fip4Selector("timelockMs()")),
      callContractView(chainId, daoContract, fip4Selector("quorumBps()")),
      callContractView(chainId, daoContract, fip4Selector("approvalBps()")),
      callContractView(chainId, daoContract, fip4Selector("totalActiveVotingPower()")),
      callContractView(chainId, daoContract, fip4Selector("participantCount()")),
      callContractView(chainId, daoContract, fip4Selector("proposalCount()")),
    ]);

    const grantAuthority = new Fip4Reader(authOut).readTag40Base36();
    const bootstrapMode = new Fip4Reader(bootOut).readBool();
    const bootstrapSunsetMs =
      sunsetOut && sunsetOut.length >= 8
        ? Number(new Fip4Reader(sunsetOut).readU64())
        : undefined;
    const votingPeriodMs = Number(new Fip4Reader(vpOut).readU64());
    const timelockMs = Number(new Fip4Reader(tlOut).readU64());
    const quorumBps = new Fip4Reader(qOut).readU16();
    const approvalBps = new Fip4Reader(appOut).readU16();
    const totalActiveVotingPower = new Fip4Reader(totPowOut).readU128();
    const participantCount = Number(new Fip4Reader(partCntOut).readU64());
    const proposalCount = Number(new Fip4Reader(propCntOut).readU64());

    // Fetch all 4 ring-fenced pool accounting records + live unclaimed FIP-101 vesting
    // (auto-claimed transparently by FortitudeGrantsDAO whenever proposals are processed).
    const vestingGenesisMs = net.vestingGenesisMs;
    const pools = {} as Record<PoolId, PoolAccounting>;
    let grexieUnclaimedVesting = 0n;
    let grexieVestingReleased: bigint | undefined = undefined;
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
        const unclaimedVesting =
          claimableOut.length >= 16 ? new Fip4Reader(claimableOut).readU128() : 0n;
        const available = inContractAvailable + unclaimedVesting;
        const totalVested = available + allocated + claimed;
        const vestingReleased =
          vestingGenesisMs && blockTimestampMs >= vestingGenesisMs
            ? (() => {
                const cum = computeFip101Vested(pid, vestingGenesisMs, blockTimestampMs);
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
              grexieVestingReleased = cum > grexieUnclaimedVesting ? cum - grexieUnclaimedVesting : 0n;
            }
          }
        } catch {
          // Leave 0n if Role 0 vesting contract is unavailable
        }
      })(),
    ]);

    // `[DAO-004]` Fetch participants with per-item error isolation so one failing record never aborts sync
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

    // `[DAO-004]` Fetch latest 50 proposals with per-proposal error isolation; older pages load via fetchProposalsPage()
    const { proposals, sponsoredContracts } = await fetchProposalsRange(
      chainId,
      daoContract,
      Math.max(1, proposalCount - 49),
      proposalCount,
      handleByTag
    );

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
      bootstrapSunsetMs,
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
      supplySnapshot,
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
  protocolVersion = 17,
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
 * `[DAO-004]` Fetches an inclusive descending range `[startPid..=endPid]` of proposals with
 * per-proposal error isolation so a single malformed or slow proposal cannot blank the directory.
 */
export async function fetchProposalsRange(
  chainId: NetworkId,
  daoContract: string,
  startPid: number,
  endPid: number,
  handleByTag?: Map<string, string>
): Promise<{ proposals: GrantProposal[]; sponsoredContracts: SponsoredContractEntry[] }> {
  const proposals: GrantProposal[] = [];
  const sponsoredContracts: SponsoredContractEntry[] = [];
  const seenSponsored = new Set<string>();
  if (!daoContract || endPid < 1 || startPid > endPid) {
    return { proposals, sponsoredContracts };
  }
  const lo = Math.max(1, startPid);
  for (let pid = endPid; pid >= lo; pid--) {
    try {
      const [pOut, vOut, vtOut] = await Promise.all([
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposal(u64)"), encodeU64Le(pid))
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVesting(u64)"), encodeU64Le(pid))
        ),
        callContractView(
          chainId,
          daoContract,
          concatBytes(fip4Selector("getProposalVotes(u64)"), encodeU64Le(pid))
        ),
      ]);
      const pr = new Fip4Reader(pOut);
      const vr = new Fip4Reader(vOut);
      const vtr = new Fip4Reader(vtOut);

      const poolId = pr.readU8() as PoolId;
      const status = pr.readU8();
      if (poolId < 1 || poolId > 4 || status === 0) continue;
      const applicant = pr.readTag40Base36();
      const recipient = pr.readTag40Base36();
      const title = pr.readString();
      const specUri = pr.readString();
      const specHash = pr.readBytes32Hex();
      const requestedAmount = pr.readU128();
      const claimedAmount = pr.readU128();

      const prop: GrantProposal = {
        id: pid,
        poolId,
        status,
        applicant,
        recipient,
        applicantHandle: handleByTag?.get(applicant.toLowerCase()),
        title,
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
        yesWeight: vtr.readU128(),
        noWeight: vtr.readU128(),
        abstainWeight: vtr.readU128(),
        vetoWeight: vtr.readU128(),
        voterCount: vtr.readU32(),
      };

      if (poolId === 4) {
        try {
          const spOut = await callContractView(
            chainId,
            daoContract,
            concatBytes(fip4Selector("getProposalSponsorship(u64)"), encodeU64Le(pid))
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
              projectTitle: title,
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
  return { proposals, sponsoredContracts };
}

export interface TxReceiptResult {
  success: boolean;
  status: string;
  blockHeight?: number;
}

/**
 * Polls `/rpc/receipt/<txHash>` briefly after wallet broadcast so on-chain contract
 * reverts (e.g. ABI mismatch or guard failure) surface immediately in the UI instead of
 * silently showing a green "submitted" banner.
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
      const res = await fetch(rpcUrl(chainId, `/receipt/0x${clean}`), { cache: "no-store" });
      if (res.ok) {
        const data = (await res.json()) as {
          success?: boolean;
          status?: string;
          block_height?: number;
        };
        if (typeof data.success === "boolean") {
          return {
            success: data.success,
            status: typeof data.status === "string" ? data.status : data.success ? "Success" : "Reverted",
            blockHeight: typeof data.block_height === "number" ? data.block_height : undefined,
          };
        }
      }
    } catch {
      // Transient network error — retry until deadline
    }
    await new Promise((resolve) => setTimeout(resolve, 700));
  }
  return null;
}
