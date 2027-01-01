/**
 * Contract-and-chain-bound 40-byte caller tags (`tag40`, 65-char `ft1...` Base36).
 *
 * Matches `crates/fort-crypto/src/tag40.rs` and `contracts/FortitudeBugBountyPayout.for`:
 *   tag40 (40 bytes) = raw_tag (32 bytes) || checksum (8 bytes)
 *   checksum = SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { bech32m } from "@scure/base";

export const MAINNET_CHAIN_ID = 4134;
export const MAINNET_BOUNTY_PROXY =
  "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96";

export const TAG40_DOMAIN_SEP = "fort:tag40:v1:";
export const TAG40_PREFIX = "ft1";
export const TAG40_BASE36_LEN = 62;
export const TAG40_STR_LEN = 65;
export const TAG40_BYTE_LEN = 40;

const BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";
const te = new TextEncoder();
const DOMAIN_BYTES = te.encode(TAG40_DOMAIN_SEP);

function hexToBytesLocal(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function decodeContractAddr32(contractAddress: string | Uint8Array): Uint8Array {
  if (contractAddress instanceof Uint8Array) {
    if (contractAddress.length !== 32) {
      throw new Error(`Contract address must be 32 bytes (got ${contractAddress.length})`);
    }
    return contractAddress;
  }
  const trimmed = contractAddress.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("fort1")) {
    if (trimmed !== lower && trimmed !== trimmed.toUpperCase()) {
      throw new Error("Mixed-case Fortitude address is invalid");
    }
    const decoded = bech32m.decode(lower as `${string}1${string}`, 128);
    const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
    if (bytes.length !== 32) {
      throw new Error(`Invalid contract address length (${bytes.length})`);
    }
    return bytes;
  }
  const b = hexToBytesLocal(trimmed);
  if (b.length !== 32) {
    throw new Error("Expected fort1... or 32-byte hex contract address");
  }
  return b;
}

function isAllZero(bytes: Uint8Array, start = 0, end = bytes.length): boolean {
  for (let i = start; i < end; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

export function tag40Checksum(
  chainId: number | bigint,
  contractAddress: string | Uint8Array,
  rawTag: Uint8Array
): Uint8Array {
  if (rawTag.length !== 32) {
    throw new Error(`rawTag must be 32 bytes (got ${rawTag.length})`);
  }
  const cid = BigInt(chainId);
  if (cid < 0n || cid >= 1n << 64n) {
    throw new Error("chainId out of u64 range");
  }
  const contractBytes = decodeContractAddr32(contractAddress);
  const preimage = new Uint8Array(14 + 8 + 32 + 32);
  preimage.set(DOMAIN_BYTES, 0);
  let tmp = cid;
  for (let i = 0; i < 8; i++) {
    preimage[14 + i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  preimage.set(contractBytes, 22);
  preimage.set(rawTag, 54);
  return sha3_256(preimage).slice(0, 8);
}

export function deriveTag40(
  rawTag: Uint8Array,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): Uint8Array {
  if (rawTag.length !== 32) {
    throw new Error(`rawTag must be 32 bytes (got ${rawTag.length})`);
  }
  if (isAllZero(rawTag)) {
    return new Uint8Array(TAG40_BYTE_LEN);
  }
  const cksum = tag40Checksum(chainId, contractAddress, rawTag);
  const out = new Uint8Array(TAG40_BYTE_LEN);
  out.set(rawTag, 0);
  out.set(cksum, 32);
  return out;
}

export function verifyTag40(
  tag40: Uint8Array,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): boolean {
  if (tag40.length !== TAG40_BYTE_LEN) return false;
  if (isAllZero(tag40, 0, 32)) {
    return isAllZero(tag40, 32, 40);
  }
  let expected: Uint8Array;
  try {
    expected = tag40Checksum(chainId, contractAddress, tag40.subarray(0, 32));
  } catch {
    return false;
  }
  for (let i = 0; i < 8; i++) {
    if (tag40[32 + i] !== expected[i]) return false;
  }
  return true;
}

export function encodeTag40Base36(tag40: Uint8Array): string {
  if (tag40.length !== TAG40_BYTE_LEN) {
    throw new Error(`tag40 must be ${TAG40_BYTE_LEN} bytes (got ${tag40.length})`);
  }
  const buf = new Uint8Array(tag40);
  const digits = new Array<string>(TAG40_BASE36_LEN);
  for (let pos = TAG40_BASE36_LEN - 1; pos >= 0; pos--) {
    let rem = 0;
    for (let i = 0; i < TAG40_BYTE_LEN; i++) {
      const acc = (rem << 8) | buf[i];
      buf[i] = Math.floor(acc / 36);
      rem = acc % 36;
    }
    digits[pos] = BASE36_ALPHABET[rem];
  }
  return `${TAG40_PREFIX}${digits.join("")}`;
}

export function decodeTag40Base36Unchecked(s: string): Uint8Array {
  const trimmed = s.trim();
  let body: string;
  if (trimmed.startsWith(TAG40_PREFIX) || trimmed.startsWith("FT1")) {
    body = trimmed.slice(TAG40_PREFIX.length);
  } else {
    throw new Error("Payout tag must be a 65-character ft1... address from Honeypot");
  }
  if (body.length !== TAG40_BASE36_LEN) {
    throw new Error(`Payout tag must be ${TAG40_STR_LEN} characters (got ${trimmed.length})`);
  }
  const out = new Uint8Array(TAG40_BYTE_LEN);
  for (let idx = 0; idx < body.length; idx++) {
    const code = body.charCodeAt(idx);
    let digit: number;
    if (code >= 48 && code <= 57) {
      digit = code - 48;
    } else if (code >= 97 && code <= 122) {
      digit = code - 97 + 10;
    } else if (code >= 65 && code <= 90) {
      digit = code - 65 + 10;
    } else {
      throw new Error(`Invalid character '${body[idx]}' in ft1... tag`);
    }
    let carry = digit;
    for (let i = TAG40_BYTE_LEN - 1; i >= 0; i--) {
      const acc = out[i] * 36 + carry;
      out[i] = acc & 0xff;
      carry = acc >>> 8;
    }
    if (carry !== 0) {
      throw new Error("ft1... tag overflows 40 bytes");
    }
  }
  return out;
}

export function decodeTag40Base36(
  s: string,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): Uint8Array {
  const bytes = decodeTag40Base36Unchecked(s);
  if (isAllZero(bytes, 0, 32)) {
    throw new Error("Zero ft1... tag is not a valid payout address");
  }
  if (!verifyTag40(bytes, chainId, contractAddress)) {
    throw new Error(
      `This ft1... tag does not match Mainnet bounty contract on chain ${String(chainId)}`
    );
  }
  return bytes;
}

export function decodeAndVerifyTag40(
  tag40: string,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): { bytes40: Uint8Array; rawTag32: Uint8Array; canonical: string } {
  const bytes40 = decodeTag40Base36(tag40, chainId, contractAddress);
  return {
    bytes40,
    rawTag32: bytes40.slice(0, 32),
    canonical: encodeTag40Base36(bytes40),
  };
}

export function verifyBountyMainnetTag40(tag40: string): {
  bytes40: Uint8Array;
  rawTag32: Uint8Array;
  canonical: string;
} {
  return decodeAndVerifyTag40(tag40, MAINNET_CHAIN_ID, MAINNET_BOUNTY_PROXY);
}

export function formatTag40(
  rawTag: string | Uint8Array,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): string {
  const raw = typeof rawTag === "string" ? hexToBytesLocal(rawTag) : rawTag;
  return encodeTag40Base36(deriveTag40(raw, chainId, contractAddress));
}
