/**
 * Contract-and-chain-bound 40-byte caller tags (`tag40`, `ft1...` Base36).
 *
 * Byte-for-byte TypeScript port of `crates/fort-crypto/src/tag40.rs` (`FIP-4` / `FIP-115` / `FIP-116`):
 *
 * ```text
 * tag40 (40 bytes) = raw_tag (32 bytes) || checksum (8 bytes)
 *
 * If raw_tag == [0; 32]:
 *   tag40 = [0; 40]   // canonical zero / null sentinel `tag40(0)`
 * Else:
 *   checksum = SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]
 * ```
 *
 * Human representation: `"ft1"` + 62-character lowercase Base36 (`0-9a-z`, big-endian 320-bit uint,
 * left-padded with `'0'`) = 65 characters total.
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { bech32m } from "@scure/base";

export const TAG40_DOMAIN_SEP = "fort:tag40:v1:";
export const TAG40_PREFIX = "ft1";
export const TAG40_BASE36_LEN = 62;
export const TAG40_STR_LEN = 65;
export const TAG40_BYTE_LEN = 40;
export const ZERO_TAG40_STR = `${TAG40_PREFIX}${"0".repeat(TAG40_BASE36_LEN)}`;

const BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";
const te = new TextEncoder();
const DOMAIN_BYTES = te.encode(TAG40_DOMAIN_SEP);

function hexToBytesLocal(hex: string): Uint8Array {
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

function bytesToHexLocal(bytes: Uint8Array, prefix = false): string {
  let out = prefix ? "0x" : "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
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
      throw new Error("Mixed-case Bech32m Fortitude address is invalid");
    }
    const decoded = bech32m.decode(lower as `${string}1${string}`);
    const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
    if (bytes.length !== 32) {
      throw new Error(`Invalid fort1 contract address length (${bytes.length})`);
    }
    return bytes;
  }
  const b = hexToBytesLocal(trimmed);
  if (b.length !== 32) {
    throw new Error(`Expected fort1... or 32-byte hex contract address (got ${b.length} bytes)`);
  }
  return b;
}

function isAllZero(bytes: Uint8Array, start = 0, end = bytes.length): boolean {
  for (let i = start; i < end; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

/**
 * Computes the 8-byte contract-and-chain-bound FIPS 202 SHA3-256 checksum for a non-zero 32-byte `rawTag`.
 */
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

/**
 * Derives the canonical 40-byte `tag40` for `(rawTag, chainId, contractAddress)`.
 * Returns `[0; 40]` for the canonical zero sentinel `rawTag == [0; 32]`.
 */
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

/**
 * Verifies that `tag40` is either the canonical zero sentinel `[0; 40]` or carries the valid
 * 8-byte checksum for `(chainId, contractAddress)`.
 * Rejects malformed zero tags (`[0; 32] || nonzero`) as well as any checksum mismatch.
 */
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

/**
 * Strictly verifies a non-zero `tag40` for `(chainId, contractAddress)`.
 */
export function verifyTag40NonZero(
  tag40: Uint8Array,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): boolean {
  return tag40.length === TAG40_BYTE_LEN && !isAllZero(tag40, 0, 32) && verifyTag40(tag40, chainId, contractAddress);
}

/**
 * Encodes a 40-byte `tag40` into its canonical 65-character `"ft1" + 62-char lowercase Base36` form.
 */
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

/**
 * Decodes a `"ft1" + 62-char Base36` string into raw 40 bytes without checking contract binding.
 * Rejects wrong prefix, wrong length, non-Base36 characters, and values `>= 2^320`.
 */
export function decodeTag40Base36Unchecked(s: string): Uint8Array {
  const trimmed = s.trim();
  let body: string;
  if (trimmed.startsWith(TAG40_PREFIX) || trimmed.startsWith("FT1")) {
    body = trimmed.slice(TAG40_PREFIX.length);
  } else {
    throw new Error(`tag40 must start with '${TAG40_PREFIX}' prefix`);
  }
  if (body.length !== TAG40_BASE36_LEN) {
    throw new Error(
      `tag40 must be ${TAG40_STR_LEN} characters ('${TAG40_PREFIX}' + ${TAG40_BASE36_LEN} base36 chars), got ${trimmed.length}`
    );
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
      throw new Error(`invalid base36 character '${body[idx]}' in tag40`);
    }
    let carry = digit;
    for (let i = TAG40_BYTE_LEN - 1; i >= 0; i--) {
      const acc = out[i] * 36 + carry;
      out[i] = acc & 0xff;
      carry = acc >>> 8;
    }
    if (carry !== 0) {
      throw new Error("tag40 base36 value overflows 40 bytes (320 bits)");
    }
  }
  return out;
}

/**
 * Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chainId, contractAddress)`.
 */
export function decodeTag40Base36(
  s: string,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): Uint8Array {
  const bytes = decodeTag40Base36Unchecked(s);
  if (!verifyTag40(bytes, chainId, contractAddress)) {
    const label = typeof contractAddress === "string" ? contractAddress : bytesToHexLocal(contractAddress, true);
    throw new Error(
      `tag40 checksum mismatch: this tag is not designated for contract ${label} on chain ${chainId}`
    );
  }
  return bytes;
}

/**
 * Convenience helper: derives `tag40` from a 32-byte `rawTag` (hex or bytes) and formats it as `"ft1..."` Base36.
 */
export function formatTag40(
  rawTag: string | Uint8Array,
  chainId: number | bigint,
  contractAddress: string | Uint8Array
): string {
  const raw = typeof rawTag === "string" ? hexToBytesLocal(rawTag) : rawTag;
  return encodeTag40Base36(deriveTag40(raw, chainId, contractAddress));
}

/**
 * Checks whether `s` is syntactically a valid 65-char `ft1...` Base36 `tag40` (fits in 320 bits).
 */
export function isValidTag40Format(s: string): boolean {
  try {
    decodeTag40Base36Unchecked(s);
    return true;
  } catch {
    return false;
  }
}

/**
 * Encodes a `tag40` input (`ft1...` Base36, `0x<80-hex>` tag40, or optional `0x<64-hex>` raw tag when
 * `(chainId, contractAddress)` is provided) into its verified 40-byte wire representation.
 */
export function encodeTag40Bytes(
  input: string | Uint8Array,
  chainId?: number | bigint,
  contractAddress?: string | Uint8Array
): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length === TAG40_BYTE_LEN) {
      if (chainId !== undefined && contractAddress !== undefined && !verifyTag40(input, chainId, contractAddress)) {
        throw new Error("tag40 checksum mismatch for target contract and chain");
      }
      return input;
    }
    if (input.length === 32 && chainId !== undefined && contractAddress !== undefined) {
      return deriveTag40(input, chainId, contractAddress);
    }
    throw new Error(`Expected 40-byte tag40 (got ${input.length} bytes)`);
  }
  const trimmed = input.trim();
  if (/^ft1/i.test(trimmed)) {
    if (chainId !== undefined && contractAddress !== undefined) {
      return decodeTag40Base36(trimmed, chainId, contractAddress);
    }
    const raw = decodeTag40Base36Unchecked(trimmed);
    if (isAllZero(raw, 0, 32) && !isAllZero(raw, 32, 40)) {
      throw new Error("Malformed zero tag40 with non-zero checksum");
    }
    return raw;
  }
  const bytes = hexToBytesLocal(trimmed);
  if (bytes.length === TAG40_BYTE_LEN) {
    if (chainId !== undefined && contractAddress !== undefined && !verifyTag40(bytes, chainId, contractAddress)) {
      throw new Error("tag40 hex checksum mismatch for target contract and chain");
    }
    if (isAllZero(bytes, 0, 32) && !isAllZero(bytes, 32, 40)) {
      throw new Error("Malformed zero tag40 with non-zero checksum");
    }
    return bytes;
  }
  if (bytes.length === 32 && chainId !== undefined && contractAddress !== undefined) {
    return deriveTag40(bytes, chainId, contractAddress);
  }
  throw new Error(
    "Expected a 65-char ft1... tag40 (or 40-byte hex tag40, or 32-byte raw tag with chainId + contract)"
  );
}

/**
 * Extracts a canonical non-zero 32-byte raw tag hex (`0x<64-hex>`) from either a `ft1...` Base36 `tag40`,
 * an 80-hex `tag40`, or a legacy 64-hex raw tag. Verifies checksum if `(chainId, contractAddress)` is supplied.
 */
export function extractRawTag32Hex(
  tag: string | null | undefined,
  chainId?: number | bigint,
  contractAddress?: string | Uint8Array
): string | null {
  if (typeof tag !== "string") return null;
  const trimmed = tag.trim();
  if (!trimmed) return null;
  try {
    if (/^ft1/i.test(trimmed)) {
      const bytes =
        chainId !== undefined && contractAddress !== undefined
          ? decodeTag40Base36(trimmed, chainId, contractAddress)
          : decodeTag40Base36Unchecked(trimmed);
      if (isAllZero(bytes, 0, 32)) return null;
      return bytesToHexLocal(bytes.subarray(0, 32), true);
    }
    const clean = trimmed.toLowerCase().replace(/^0x/, "");
    if (/^[a-f0-9]{80}$/.test(clean)) {
      const bytes = hexToBytesLocal(clean);
      if (chainId !== undefined && contractAddress !== undefined && !verifyTag40(bytes, chainId, contractAddress)) {
        return null;
      }
      if (isAllZero(bytes, 0, 32)) return null;
      return bytesToHexLocal(bytes.subarray(0, 32), true);
    }
    if (/^[a-f0-9]{64}$/.test(clean) && !/^0+$/.test(clean)) {
      return `0x${clean}`;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Normalizes any valid non-zero `tag40` (`ft1...` Base36, 80-hex `tag40`, or 64-hex raw tag when
 * `(chainId, contractAddress)` is provided) to its canonical lowercase 65-char `ft1...` Base36 string.
 */
export function normalizeTag40Str(
  tag: string | null | undefined,
  chainId?: number | bigint,
  contractAddress?: string | Uint8Array
): string | null {
  if (typeof tag !== "string") return null;
  const trimmed = tag.trim();
  if (!trimmed) return null;
  try {
    const bytes = encodeTag40Bytes(trimmed, chainId, contractAddress);
    if (isAllZero(bytes, 0, 32)) return null;
    return encodeTag40Base36(bytes);
  } catch {
    return null;
  }
}
