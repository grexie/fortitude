/**
 * FIP-4 Deterministic Binary ABI Codec, FIP-118 KoalaBear `forts3:` (ML-KEM-1024) Shielded Address
 * Validator, Bech32m `fort1...` Codec, and Exact Integer Per-Grant Vesting Calculator (`FIP-116`).
 *
 * Verified 1-for-1 against `contracts/FortitudeGrantsDAO.for` and `forc selectors`.
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { bech32m } from "@scure/base";
import { TAG40_BYTE_LEN, encodeTag40Base36 } from "./tag40";

export * from "./tag40";

export const FORT_HRP = "fort";
export const FORT_DECIMALS = 18;
export const ONE_FORT = 10n ** 18n;
export const KOALABEAR_PRIME = 2130706433n; // 2^31 - 2^24 + 1 (0x7f000001)
export const KEM_ALG_ML_KEM_1024 = 0x02;
export const VIEWING_EK_LEN = 1568; // ML-KEM-1024 encapsulation key (FIP-118)
export const FORTS3_PUB_LEN = 1 + 32 + VIEWING_EK_LEN; // 1,601 bytes (kem_alg || spend_pk || viewing_ek)
export const FORTS3_RAW_LEN = FORTS3_PUB_LEN + 4; // 1,605 bytes (+ 4-byte SHA3 checksum)
export const SEALED_ENVELOPE_BYTES = 1813; // FIP-115 + FIP-118 ML-KEM-1024 sealed envelope
export const ML_DSA_65_PUBKEY_LEN = 1952; // NIST FIPS 204 ML-DSA-65 public key length
export const ML_DSA_65_SIG_LEN = 3309; // NIST FIPS 204 ML-DSA-65 signature length
export const FIP103_SPONSOR_ID_DOMAIN = "fort:fip103:sponsor-id:v1:";
export const BPS_DENOM = 10_000n;

const te = new TextEncoder();
const td = new TextDecoder();

export function bytesToHex(bytes: Uint8Array, prefix = false): string {
  let out = prefix ? "0x" : "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid hex string: "${hex.slice(0, 24)}"`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function sha3Hex(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? te.encode(input) : input;
  return bytesToHex(sha3_256(bytes), true);
}

/**
 * Derives canonical `FIP-103` `sponsor_id = SHA3-256("fort:fip103:sponsor-id:v1:" || sponsor_pubkey)`
 * matching `fort_crypto::derive_fip103_sponsor_id` and `FortitudeGrantsDAO::bridgePool4ToL1`.
 */
export function deriveFip103SponsorId(sponsorPubkey: Uint8Array): Uint8Array {
  if (sponsorPubkey.length !== ML_DSA_65_PUBKEY_LEN) {
    throw new Error(
      `ML-DSA-65 sponsor public key must be ${ML_DSA_65_PUBKEY_LEN} bytes (got ${sponsorPubkey.length})`
    );
  }
  return sha3_256(concatBytes(te.encode(FIP103_SPONSOR_ID_DOMAIN), sponsorPubkey));
}

// --- FIP-4 Selectors & Primitive Encoders ---

export function fip4Selector(signature: string): Uint8Array {
  const s = signature.trim();
  if (s === "init" || s.startsWith("init(")) {
    return new Uint8Array([0, 0, 0, 0]);
  }
  return sha3_256(te.encode(s)).slice(0, 4);
}

export function fip4SelectorHex(signature: string): string {
  return bytesToHex(fip4Selector(signature), true);
}

/**
 * Exact hardened v0.9.3+ user-only `FortitudeGrantsDAO` write methods allowlisted by the L1
 * FIP-103 paymaster (`apps/grants/solid-app/src/sponsor.rs::ALLOWED_DAO_SIGNATURES`).
 * Legacy v0.8.10 fallback selectors and privileged/bootstrap authority actions (`setReputation`,
 * `authorityAwardGrant`, `revokeGrant`, `fundPool`, `setModerator`, `setProposalBlacklist`, etc.)
 * are never sponsored.
 */
export const SPONSOR_ALLOWLISTED_DAO_SIGNATURES: readonly string[] = [
  "registerParticipant(string,string,bytes32,bytes32,bytes,u32,bytes32,bytes)",
  "linkDisplayAddress(bytes32,bytes,bytes)",
  "updateReceivingAddress(bytes32,bytes,u32,bytes32,bytes)",
  "syncDecayedReputation(tag40)",
  "refreshMyActivity()",
  "proposeGovAction(u8,tag40,u16,u64,u16)",
  "govUpdateReputation(u64)",
  "submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)",
  "castVote(u64,u8)",
  "queueProposal(u64)",
  "vetoProposal(u64)",
  "finalizeAndAward(u64)",
  "executeGovernanceParams()",
  "approveMilestone(u64)",
  "challengeMilestone(u64)",
  "claimGrantVested(u64,uint128,bytes)",
  "voteRevokeGrant(u64,bool)",
  "bridgePool4ToL1(bytes32,bytes32,bytes,bytes)",
  "reclaimExpiredSponsorship(bytes32)",
];

const SPONSOR_ALLOWLISTED_SELECTOR_SET: ReadonlySet<string> = new Set(
  SPONSOR_ALLOWLISTED_DAO_SIGNATURES.map((sig) => fip4SelectorHex(sig).toLowerCase())
);

export function isSponsorAllowlistedCalldata(dataHex: string): boolean {
  const normalized = dataHex.trim().toLowerCase();
  const raw = normalized.startsWith("0x") ? normalized.slice(2) : normalized;
  if (raw.length < 8) return false;
  return SPONSOR_ALLOWLISTED_SELECTOR_SET.has(`0x${raw.slice(0, 8)}`);
}

export function encodeU8(v: number | bigint): Uint8Array {
  return new Uint8Array([Number(BigInt(v) & 0xffn)]);
}

export function encodeBool(v: boolean): Uint8Array {
  return new Uint8Array([v ? 1 : 0]);
}

export function encodeU16Le(v: number | bigint): Uint8Array {
  const b = new Uint8Array(2);
  const n = Number(BigInt(v) & 0xffffn);
  b[0] = n & 0xff;
  b[1] = (n >> 8) & 0xff;
  return b;
}

export function encodeU32Le(v: number | bigint): Uint8Array {
  const n = Number(BigInt(v) & 0xffffffffn);
  const b = new Uint8Array(4);
  b[0] = n & 0xff;
  b[1] = (n >> 8) & 0xff;
  b[2] = (n >> 16) & 0xff;
  b[3] = (n >> 24) & 0xff;
  return b;
}

export function encodeU64Le(v: number | bigint): Uint8Array {
  let n = BigInt(v);
  if (n < 0n || n >= 1n << 64n) throw new Error("u64 out of range");
  const b = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    b[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return b;
}

export function encodeU128Le(v: number | bigint): Uint8Array {
  let n = BigInt(v);
  if (n < 0n || n >= 1n << 128n) throw new Error("uint128 out of range");
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return b;
}

export function encodeString(s: string): Uint8Array {
  const b = te.encode(s);
  if (b.length > 0xffff) throw new Error("FIP-4 string exceeds 65,535 bytes");
  return concatBytes(encodeU16Le(b.length), b);
}

export function encodeBytes(b: Uint8Array): Uint8Array {
  if (b.length > 0xffff) throw new Error("FIP-4 bytes exceeds 65,535 bytes");
  return concatBytes(encodeU16Le(b.length), b);
}

export function encodeBytes32(input: string | Uint8Array): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length !== 32) throw new Error(`Expected 32 bytes, got ${input.length}`);
    return input;
  }
  const s = input.trim();
  if (s.toLowerCase().startsWith("fort1")) return decodeFortAddress(s);
  const b = hexToBytes(s);
  if (b.length !== 32) throw new Error(`Expected 32-byte hex or fort1..., got ${b.length} bytes`);
  return b;
}

// --- FIP-4 Binary Reader ---

export class Fip4Reader {
  private off = 0;
  constructor(private readonly buf: Uint8Array) {}

  readBool(): boolean {
    if (this.off + 1 > this.buf.length) throw new Error("Truncated bool");
    return this.buf[this.off++] !== 0;
  }

  readU8(): number {
    if (this.off + 1 > this.buf.length) throw new Error("Truncated u8");
    return this.buf[this.off++];
  }

  readU16(): number {
    if (this.off + 2 > this.buf.length) throw new Error("Truncated u16");
    const v = this.buf[this.off] | (this.buf[this.off + 1] << 8);
    this.off += 2;
    return v;
  }

  readU32(): number {
    if (this.off + 4 > this.buf.length) throw new Error("Truncated u32");
    const v =
      (this.buf[this.off] |
        (this.buf[this.off + 1] << 8) |
        (this.buf[this.off + 2] << 16) |
        (this.buf[this.off + 3] << 24)) >>>
      0;
    this.off += 4;
    return v;
  }

  readU64(): bigint {
    if (this.off + 8 > this.buf.length) throw new Error("Truncated u64");
    let v = 0n;
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(this.buf[this.off + i]);
    this.off += 8;
    return v;
  }

  readU128(): bigint {
    if (this.off + 16 > this.buf.length) throw new Error("Truncated uint128");
    let v = 0n;
    for (let i = 15; i >= 0; i--) v = (v << 8n) | BigInt(this.buf[this.off + i]);
    this.off += 16;
    return v;
  }

  readBytes32Hex(): string {
    if (this.off + 32 > this.buf.length) throw new Error("Truncated bytes32");
    const hex = bytesToHex(this.buf.slice(this.off, this.off + 32), true);
    this.off += 32;
    return hex;
  }

  readTag40Bytes(): Uint8Array {
    if (this.off + TAG40_BYTE_LEN > this.buf.length) throw new Error("Truncated tag40");
    const out = this.buf.slice(this.off, this.off + TAG40_BYTE_LEN);
    this.off += TAG40_BYTE_LEN;
    return out;
  }

  readTag40Base36(): string {
    return encodeTag40Base36(this.readTag40Bytes());
  }

  readString(): string {
    const len = this.readU16();
    if (this.off + len > this.buf.length) throw new Error("Truncated string");
    const s = td.decode(this.buf.slice(this.off, this.off + len));
    this.off += len;
    return s;
  }
}

// --- Bech32m `fort1...` Codec ---

export function encodeFortAddress(bytes: Uint8Array): string {
  if (bytes.length !== 32) throw new Error(`Fortitude address must be 32 bytes (got ${bytes.length})`);
  return bech32m.encode(FORT_HRP, bech32m.toWords(bytes));
}

export function decodeFortAddress(input: string): Uint8Array {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith(`${FORT_HRP}1`)) {
    if (trimmed !== lower && trimmed !== trimmed.toUpperCase()) {
      throw new Error("Mixed-case Bech32m Fortitude address is invalid");
    }
    const decoded = bech32m.decode(lower as `${string}1${string}`);
    const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
    if (bytes.length !== 32) throw new Error("Invalid fort1 address length");
    return bytes;
  }
  const b = hexToBytes(trimmed);
  if (b.length !== 32) throw new Error("Expected fort1... Bech32m or 32-byte hex");
  return b;
}

export function isValidFortAddress(input: string): boolean {
  try {
    return input.trim().toLowerCase().startsWith("fort1") && decodeFortAddress(input).length === 32;
  } catch {
    return false;
  }
}

// --- FIP-118 KoalaBear `forts3:` (ML-KEM-1024) Shielded Receiving Address Parser & Validator ---

export interface ParsedForts3Address {
  raw: string;
  kemAlg: number; // 0x02 = ML-KEM-1024
  spendPk: Uint8Array; // 32 bytes
  spendPkHex: string;
  viewingEk: Uint8Array; // 1,568 bytes (ML-KEM-1024)
  checksum: Uint8Array; // 4 bytes
  checksumHex: string;
  displayId: string; // fort1...
}

function fromBase64Url(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Strictly validates a Honeypot / Fortitude `forts3:...` FIP-118 ML-KEM-1024 shielded receiving
 * address (`0x02 || spend_pk[32] || viewing_ek[1568] || SHA3-256("fort:forts3:v1:" || pub)[0..4]`).
 * Legacy `forts2:` (ML-KEM-768) and `forts1:` addresses are strictly rejected on Protocol V16.
 */
export function parseAndValidateForts3(input: string): ParsedForts3Address {
  const trimmed = input.trim();
  if (trimmed.startsWith("forts2:") || trimmed.startsWith("forts1:")) {
    throw new Error(
      "Legacy forts2:/forts1: addresses are rejected on Protocol V16. Copy your new FIP-118 ML-KEM-1024 forts3: address from Honeypot Receive."
    );
  }
  if (!trimmed.startsWith("forts3:")) {
    throw new Error("Shielded receiving address must start with forts3: (copy from Honeypot Receive)");
  }
  const payload = trimmed.slice("forts3:".length);
  if (!/^[A-Za-z0-9_-]+$/.test(payload)) {
    throw new Error("Invalid base64url characters in forts3: address");
  }
  const raw = fromBase64Url(payload);
  if (raw.length !== FORTS3_RAW_LEN) {
    throw new Error(`Invalid forts3: decoded length (expected ${FORTS3_RAW_LEN} bytes, got ${raw.length})`);
  }

  const kemAlg = raw[0];
  if (kemAlg !== KEM_ALG_ML_KEM_1024) {
    throw new Error(`Unsupported KEM algorithm ID 0x${kemAlg.toString(16)} in forts3: address (expected 0x02 ML-KEM-1024)`);
  }
  const spendPk = raw.slice(1, 33);
  const viewingEk = raw.slice(33, 33 + VIEWING_EK_LEN);
  const checksum = raw.slice(FORTS3_PUB_LEN, FORTS3_RAW_LEN);

  // Verify non-zero canonical KoalaBear u32 LE limbs (< 2^31 - 2^24 + 1)
  let nonZero = 0n;
  for (let limb = 0; limb < 8; limb++) {
    const off = limb * 4;
    const v =
      BigInt(spendPk[off]) |
      (BigInt(spendPk[off + 1]) << 8n) |
      (BigInt(spendPk[off + 2]) << 16n) |
      (BigInt(spendPk[off + 3]) << 24n);
    if (v >= KOALABEAR_PRIME) {
      throw new Error(`Non-canonical KoalaBear spend_pk limb ${limb} in forts3: address`);
    }
    nonZero |= v;
  }
  if (nonZero === 0n) {
    throw new Error("Zero spend_pk in forts3: address");
  }

  // Verify exact 4-byte domain-separated checksum binding KEM alg + spend_pk + viewing_ek
  const pub = raw.slice(0, FORTS3_PUB_LEN);
  const expectedHash = sha3_256(concatBytes(te.encode("fort:forts3:v1:"), pub));
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expectedHash[i]) {
      throw new Error("Invalid forts3: checksum (address corrupted or truncated)");
    }
  }

  const displayDigest = sha3_256(concatBytes(te.encode("fort:addr:v1:"), pub));
  const displayId = encodeFortAddress(displayDigest);

  return {
    raw: trimmed,
    kemAlg,
    spendPk,
    spendPkHex: bytesToHex(spendPk, true),
    viewingEk,
    checksum,
    checksumHex: bytesToHex(checksum, true),
    displayId,
  };
}

// --- Exact Integer Per-Grant Vesting Calculation (Matches FortitudeGrantsDAO.for::claimableGrant) ---

export interface GrantVestingSchedule {
  totalAmount: bigint;
  upfrontBps: number;
  startTimeMs: number;
  cliffDurationMs: number;
  vestingDurationMs: number;
  milestoneCount: number;
  approvedMilestones: number;
  claimedAmount: bigint;
}

export function computeVestedAt(s: GrantVestingSchedule, timestampMs: number): bigint {
  if (timestampMs < s.startTimeMs || s.totalAmount <= 0n) return 0n;
  const upfront = (s.totalAmount * BigInt(s.upfrontBps)) / BPS_DENOM;
  const cliffEnd = s.startTimeMs + s.cliffDurationMs;

  let timeVested = upfront;
  if (timestampMs >= cliffEnd) {
    if (s.vestingDurationMs <= 0) {
      timeVested = s.totalAmount;
    } else {
      const elapsed = timestampMs - cliffEnd;
      if (elapsed >= s.vestingDurationMs) {
        timeVested = s.totalAmount;
      } else {
        const rem = s.totalAmount - upfront;
        timeVested = upfront + (rem * BigInt(elapsed)) / BigInt(s.vestingDurationMs);
      }
    }
  }

  // DAO-003: ALL grants including 1-milestone grants require milestone approval beyond upfront!
  const msUnlocked =
    s.milestoneCount > 0
      ? (s.totalAmount * BigInt(s.approvedMilestones)) / BigInt(s.milestoneCount)
      : 0n;
  const msCap = msUnlocked > upfront ? msUnlocked : upfront;

  return timeVested < msCap ? timeVested : msCap;
}

export function computeClaimableAt(s: GrantVestingSchedule, timestampMs: number): bigint {
  const vested = computeVestedAt(s, timestampMs);
  return vested > s.claimedAmount ? vested - s.claimedAmount : 0n;
}

// --- Human Formatting ---

export function formatFort(wei: bigint | string, maxFrac = 4): string {
  const val = typeof wei === "bigint" ? wei : BigInt(wei || "0");
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / ONE_FORT;
  const frac = abs % ONE_FORT;
  const wholeFmt = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const sign = neg ? "-" : "";
  if (frac === 0n || maxFrac === 0) return `${sign}${wholeFmt}`;
  const fracStr = frac
    .toString()
    .padStart(18, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return fracStr ? `${sign}${wholeFmt}.${fracStr}` : `${sign}${wholeFmt}`;
}

export function formatCompactFort(wei: bigint | string): string {
  const val = typeof wei === "bigint" ? wei : BigInt(wei || "0");
  const num = Number(val / (ONE_FORT / 1000n)) / 1000;
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2)}M`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K`;
  if (num >= 1) return num.toFixed(2).replace(/\.?0+$/, "");
  if (val === 0n) return "0";
  return formatFort(val, 4);
}

const FORT_METRIC_UNITS: ReadonlyArray<{ unit: string; scale: bigint }> = [
  { unit: "GFORT", scale: 10n ** 27n },
  { unit: "MFORT", scale: 10n ** 24n },
  { unit: "kFORT", scale: 10n ** 21n },
  { unit: "FORT", scale: 10n ** 18n },
  { unit: "mFORT", scale: 10n ** 15n },
  { unit: "μFORT", scale: 10n ** 12n },
  { unit: "nFORT", scale: 10n ** 9n },
  { unit: "pFORT", scale: 10n ** 6n },
  { unit: "fFORT", scale: 10n ** 3n },
  { unit: "aFORT", scale: 1n },
];

export function formatFortMetric(wei: bigint | string): string {
  const val = typeof wei === "bigint" ? wei : BigInt(wei || "0");
  if (val === 0n) return "0 FORT";
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const sign = neg ? "-" : "";

  let idx = FORT_METRIC_UNITS.length - 1;
  for (let i = 0; i < FORT_METRIC_UNITS.length; i++) {
    if (abs >= FORT_METRIC_UNITS[i].scale) {
      idx = i;
      break;
    }
  }

  let { unit, scale } = FORT_METRIC_UNITS[idx];
  let tenths = (abs * 10n + scale / 2n) / scale;
  if (tenths >= 10_000n && idx > 0) {
    idx -= 1;
    ({ unit, scale } = FORT_METRIC_UNITS[idx]);
    tenths = (abs * 10n + scale / 2n) / scale;
  }
  const whole = tenths / 10n;
  const frac = tenths % 10n;
  return frac === 0n ? `${sign}${whole} ${unit}` : `${sign}${whole}.${frac} ${unit}`;
}

/**
 * Formats a remaining allowance with enough decimal precision (floored, never rounded up)
 * to reflect even micro-FORT fees consumed from `cap` (e.g. `100 FORT - 5.5 μFORT` -> `99.9999945 FORT`).
 */
export function formatFortRemaining(remaining: bigint, cap: bigint): string {
  if (remaining <= 0n) return "0 FORT";
  if (cap <= remaining) return `${formatFort(remaining, 4)} FORT`;
  const spent = cap - remaining;
  const spentWhole = spent / ONE_FORT;
  let maxFrac = 4;
  if (spentWhole === 0n) {
    const spentFracStr = (spent % ONE_FORT).toString().padStart(18, "0");
    const firstNonZero = spentFracStr.search(/[1-9]/);
    if (firstNonZero >= 0) {
      maxFrac = Math.min(18, Math.max(4, firstNonZero + 3));
    }
  }
  return `${formatFort(remaining, maxFrac)} FORT`;
}

export interface L1SponsorUsageTelemetry {
  l1Remaining: bigint;
  l1Spent: bigint;
  l1EpochSpent: bigint;
}

/**
 * Computes live Layer-1 `FIP-103` paymaster spend & remaining balance for a registered Pool 4
 * contract without mutating or conflating `FortitudeGrantsDAO` contract settlement fields (`[DAO-001]`).
 */
export function computeL1SponsorTelemetry(
  approvedAllocation: bigint,
  l1Status:
    | {
        active?: boolean;
        chain_id: number;
        dao_contract?: string;
        remaining_budget?: string;
        epoch_spent?: string;
      }
    | null
    | undefined,
  targetContract: string | undefined,
  chainId: number
): L1SponsorUsageTelemetry | null {
  if (
    !l1Status ||
    l1Status.chain_id !== chainId ||
    !l1Status.dao_contract ||
    !targetContract ||
    l1Status.dao_contract.toLowerCase() !== targetContract.toLowerCase() ||
    l1Status.remaining_budget == null
  ) {
    return null;
  }
  const l1Remaining = BigInt(l1Status.remaining_budget || "0");
  const l1EpochSpent = BigInt(l1Status.epoch_spent || "0");
  if (!l1Status.active && l1Remaining === 0n && l1EpochSpent === 0n) {
    return null;
  }
  const delta = approvedAllocation > l1Remaining ? approvedAllocation - l1Remaining : 0n;
  const l1Spent = delta >= l1EpochSpent ? delta : l1EpochSpent;
  return { l1Remaining, l1Spent, l1EpochSpent };
}

export function parseFortToWei(input: string): bigint {
  const clean = input.trim().replace(/,/g, "");
  if (!/^\d+(\.\d+)?$/.test(clean)) {
    throw new Error("Enter a valid non-negative FORT amount");
  }
  const [w, f = ""] = clean.split(".");
  if (f.length > 18) throw new Error("Maximum 18 decimal places");
  return BigInt(w) * ONE_FORT + BigInt(f.padEnd(18, "0") || "0");
}

export function shortHex(s: string | null | undefined, start = 10, end = 6): string {
  if (!s) return "—";
  if (s.length <= start + end + 3) return s;
  return `${s.slice(0, start)}…${s.slice(-end)}`;
}
