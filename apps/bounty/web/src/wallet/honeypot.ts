/**
 * First-Party Honeypot End-to-End Encrypted WalletConnect v2 Client (`https://honeypot.grexie.com`)
 *
 * Hybrid PQ E2E protocol (X25519 + ML-KEM-1024 + transcript-bound HKDF-SHA256 `hkdf-v4` + AES-256-GCM)
 * targeting Mainnet `fortitude:4134` and `FortitudeBugBountyProxy` (`ft1...` tag40 payout identity).
 */

import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { fromBase64Url, toBase64Url } from "../api/client";
import { bytesToHex, hexToBytes } from "../crypto/pqBounty";
import {
  decodeAndVerifyTag40,
  decodeTag40Base36,
  encodeTag40Base36,
  formatTag40,
  MAINNET_BOUNTY_PROXY,
  MAINNET_CHAIN_ID,
} from "../crypto/tag40";

export const HONEYPOT_ORIGIN = "https://honeypot.grexie.com";

const te = new TextEncoder();
const td = new TextDecoder();

const WC_MAX_SKEW_MS = 5 * 60 * 1000;
const SESSION_STORAGE_KEY = "fortitude_bounty:honeypot_session:v1";
const ML_KEM_1024_BYTES = 1568;

export const BOUNTY_WC_METHODS = ["fort_getTag40", "fort_signTransaction", "fort_signMessage"];

export interface HoneypotTag40Result {
  tag40: string;
  tag40Hex: string;
  rawTagHex: string;
  contract: string;
  chainId: number;
}

export interface HoneypotSession {
  sessionTopic: string;
  sessionKeyHex: string;
  sessionAuthHex?: string;
  safetyCode: string;
  e2eSuite: "x25519-mlkem1024";
  e2eKeySep: "hkdf-v4";
  chains: string[];
  methods: string[];
  accounts: string[];
  fortAddress: string;
  publicKeyHex?: string; // 1952-byte ML-DSA-65 public key hex from Honeypot fortitudeMeta
  bountyTag40?: string; // Verified 65-char Mainnet FortitudeBugBountyProxy ft1... tag40
  bountyRawTagHex?: string;
  contractTags?: Record<string, string>;
  contractRawTags?: Record<string, string>;
  chainId: number;
  connectedAt: number;
}

interface RelayEnvelope {
  id: string;
  topic: string;
  sender: string;
  ciphertext: string;
  ts: number;
  sk?: string;
}

function randomHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function csprngId(prefix: string): string {
  return `${prefix}_${randomHex(12)}`;
}

function deriveTopic(keyHex: string): string {
  return bytesToHex(sha256(hexToBytes(keyHex)));
}

async function deriveRelayAuth(keyHex: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  try {
    const hkdfKey = await crypto.subtle.importKey("raw", keyBytes as BufferSource, "HKDF", false, [
      "deriveBits",
    ]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: te.encode("honeypot:wc:relay-auth:v1"),
      },
      hkdfKey,
      256
    );
    return bytesToHex(new Uint8Array(bits));
  } finally {
    keyBytes.fill(0);
  }
}

function buildHybridTranscriptSalt(args: {
  pairingTopic: string;
  proposalId: string;
  proposerX25519PubHex: string;
  proposerMlKemEkHex: string;
  responderX25519PubHex: string;
  mlKemCiphertextHex: string;
}): Uint8Array {
  const canonical = [
    "honeypot:wc:e2e:pq-v4-salt:v1",
    args.pairingTopic.trim().toLowerCase(),
    args.proposalId.trim(),
    args.proposerX25519PubHex.trim().replace(/^0x/i, "").toLowerCase(),
    args.proposerMlKemEkHex.trim().replace(/^0x/i, "").toLowerCase(),
    args.responderX25519PubHex.trim().replace(/^0x/i, "").toLowerCase(),
    args.mlKemCiphertextHex.trim().replace(/^0x/i, "").toLowerCase(),
  ].join("\n");
  return sha256(te.encode(canonical));
}

async function deriveHybridSessionKey(args: {
  myX25519PrivHex: string;
  myX25519PubHex: string;
  peerX25519PubHex: string;
  myMlKemSkHex: string;
  myMlKemEkHex: string;
  mlKemCiphertextHex: string;
  pairingTopic: string;
  proposalId: string;
}): Promise<{
  sessionKeyHex: string;
  sessionTopic: string;
  sessionAuthHex: string;
  safetyCode: string;
}> {
  if (!/^[0-9a-fA-F]{64}$/.test(args.peerX25519PubHex.trim())) {
    throw new Error("Invalid peer X25519 public key");
  }
  const cleanCt = args.mlKemCiphertextHex.trim().replace(/^0x/i, "");
  if (cleanCt.length !== ML_KEM_1024_BYTES * 2 || !/^[0-9a-fA-F]+$/.test(cleanCt)) {
    throw new Error("Invalid ML-KEM-1024 ciphertext from Honeypot");
  }
  const priv = hexToBytes(args.myX25519PrivHex);
  const peerPub = hexToBytes(args.peerX25519PubHex.trim());
  const dk = hexToBytes(args.myMlKemSkHex);
  const ct = hexToBytes(cleanCt);
  let xShared: Uint8Array | null = null;
  let kemShared: Uint8Array | null = null;
  let ikm: Uint8Array | null = null;
  let encKey: Uint8Array | null = null;
  let topicBytes: Uint8Array | null = null;
  let authBytes: Uint8Array | null = null;
  try {
    xShared = x25519.getSharedSecret(priv, peerPub);
    let nz = 0;
    for (let i = 0; i < xShared.length; i++) nz |= xShared[i];
    if (nz === 0) throw new Error("Rejected low-order X25519 key");
    kemShared = ml_kem1024.decapsulate(ct, dk);
    ikm = new Uint8Array(xShared.length + kemShared.length);
    ikm.set(xShared, 0);
    ikm.set(kemShared, xShared.length);
    const salt = buildHybridTranscriptSalt({
      pairingTopic: args.pairingTopic,
      proposalId: args.proposalId,
      proposerX25519PubHex: args.myX25519PubHex,
      proposerMlKemEkHex: args.myMlKemEkHex,
      responderX25519PubHex: args.peerX25519PubHex,
      mlKemCiphertextHex: cleanCt,
    });
    const hkdfKey = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
      "deriveBits",
    ]);
    const [encBits, topicBits, authBits] = await Promise.all([
      crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: te.encode("honeypot:wc:e2e:pq-v4:enc"),
        },
        hkdfKey,
        256
      ),
      crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: te.encode("honeypot:wc:e2e:pq-v4:topic"),
        },
        hkdfKey,
        256
      ),
      crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt as BufferSource,
          info: te.encode("honeypot:wc:e2e:pq-v4:auth"),
        },
        hkdfKey,
        256
      ),
    ]);
    encKey = new Uint8Array(encBits);
    topicBytes = new Uint8Array(topicBits);
    authBytes = new Uint8Array(authBits);
    const sessionKeyHex = bytesToHex(encKey);
    const sessionTopic = bytesToHex(topicBytes);
    const sessionAuthHex = bytesToHex(authBytes);
    const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
    const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
    return { sessionKeyHex, sessionTopic, sessionAuthHex, safetyCode };
  } finally {
    priv.fill(0);
    dk.fill(0);
    if (xShared) xShared.fill(0);
    if (kemShared) kemShared.fill(0);
    if (ikm) ikm.fill(0);
    if (encKey) encKey.fill(0);
    if (topicBytes) topicBytes.fill(0);
    if (authBytes) authBytes.fill(0);
  }
}

async function e2eEncrypt(keyHex: string, payload: unknown, aad: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = te.encode(JSON.stringify(payload));
  try {
    const k = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: te.encode(aad) as BufferSource },
      k,
      pt as BufferSource
    );
    const out = new Uint8Array(1 + 12 + ct.byteLength);
    out[0] = 0x01;
    out.set(iv, 1);
    out.set(new Uint8Array(ct), 13);
    return toBase64Url(out);
  } finally {
    keyBytes.fill(0);
    pt.fill(0);
  }
}

async function e2eDecrypt<T = Record<string, unknown>>(
  keyHex: string,
  b64: string,
  aad: string
): Promise<T> {
  const raw = fromBase64Url(b64);
  if (raw.length < 14 || raw[0] !== 0x01) throw new Error("Invalid E2E envelope");
  const keyBytes = hexToBytes(keyHex);
  try {
    const k = await crypto.subtle.importKey(
      "raw",
      keyBytes as BufferSource,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const pt = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: raw.subarray(1, 13) as BufferSource,
        additionalData: te.encode(aad) as BufferSource,
      },
      k,
      raw.subarray(13) as BufferSource
    );
    return JSON.parse(td.decode(new Uint8Array(pt))) as T;
  } finally {
    keyBytes.fill(0);
  }
}

function isFreshTs(ts: unknown): boolean {
  return (
    typeof ts === "number" && Number.isFinite(ts) && Math.abs(Date.now() - ts) <= WC_MAX_SKEW_MS
  );
}

export class HoneypotBountyWallet {
  private readonly selfId = csprngId("bounty");
  private readonly relayOrigin = HONEYPOT_ORIGIN;
  private walletWindow: Window | null = null;
  private activeConnect: Promise<HoneypotSession> | null = null;
  private disconnectGen = 0;
  private sessionSwitchGen = 0;
  private listeners = new Set<(sess: HoneypotSession | null) => void>();
  public session: HoneypotSession | null = null;

  constructor() {
    this.session = this.loadSavedSession();
  }

  subscribe(listener: (sess: HoneypotSession | null) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify(): void {
    for (const cb of this.listeners) {
      try {
        cb(this.session);
      } catch {}
    }
  }

  private loadSavedSession(): HoneypotSession | null {
    try {
      const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as HoneypotSession;
      if (parsed.bountyTag40) {
        decodeAndVerifyTag40(parsed.bountyTag40, MAINNET_CHAIN_ID, MAINNET_BOUNTY_PROXY);
      }
      return parsed;
    } catch {
      return null;
    }
  }

  private saveSession(s: HoneypotSession | null): void {
    this.session = s;
    try {
      if (s) sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(s));
      else sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {}
    this.notify();
  }

  private async publish(
    topic: string,
    keyHex: string,
    payload: Record<string, unknown>,
    authHex?: string
  ): Promise<void> {
    const id = csprngId("msg");
    const ts = Date.now();
    const aad = `${topic}:${this.selfId}`;
    const ciphertext = await e2eEncrypt(keyHex, { ...payload, envId: id }, aad);
    const auth = authHex ?? (await deriveRelayAuth(keyHex));
    const res = await fetch(`${this.relayOrigin}/api/wc/publish`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id, topic, sender: this.selfId, ciphertext, ts, auth }),
    });
    if (!res.ok) {
      throw new Error(`Honeypot relay publish failed (HTTP ${res.status})`);
    }
  }

  private async poll(topic: string, keyHex: string, authHex?: string): Promise<RelayEnvelope[]> {
    const auth = authHex ?? (await deriveRelayAuth(keyHex));
    const res = await fetch(`${this.relayOrigin}/api/wc/poll`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ topic, auth, limit: 40 }),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { messages?: RelayEnvelope[] };
    return Array.isArray(data?.messages) ? data.messages : [];
  }

  private async ack(topic: string, keyHex: string, sks: string[], authHex?: string): Promise<void> {
    if (!sks.length) return;
    try {
      const auth = authHex ?? (await deriveRelayAuth(keyHex));
      await fetch(`${this.relayOrigin}/api/wc/ack`, {
        method: "POST",
        credentials: "omit",
        cache: "no-store",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ topic, auth, sks }),
      });
    } catch {}
  }

  async connect(
    onPendingLink?: (uri: string, walletUrl: string) => void
  ): Promise<HoneypotSession> {
    if (this.activeConnect) {
      return this.activeConnect;
    }
    const run = this.connectInner(onPendingLink);
    this.activeConnect = run;
    try {
      return await run;
    } finally {
      if (this.activeConnect === run) {
        this.activeConnect = null;
      }
    }
  }

  /**
   * Connects Honeypot on Mainnet (`fortitude:4134`) and guarantees a locally verified 65-char
   * `ft1...` tag40 for Mainnet `FortitudeBugBountyProxy`.
   */
  async connectAndGetBountyTag40(
    onPendingLink?: (uri: string, walletUrl: string) => void
  ): Promise<{ session: HoneypotSession; tag40: string; rawTagHex: string }> {
    const sess = await this.connect(onPendingLink);
    const existing = sess.bountyTag40 ?? sess.contractTags?.[MAINNET_BOUNTY_PROXY];
    if (existing) {
      const verified = decodeAndVerifyTag40(existing, MAINNET_CHAIN_ID, MAINNET_BOUNTY_PROXY);
      const rawTagHex = `0x${bytesToHex(verified.rawTag32)}`;
      if (sess.bountyTag40 !== verified.canonical) {
        this.saveSession({
          ...sess,
          bountyTag40: verified.canonical,
          bountyRawTagHex: rawTagHex,
        });
      }
      return {
        session: this.session ?? sess,
        tag40: verified.canonical,
        rawTagHex,
      };
    }
    const tagRes = await this.getTag40(
      MAINNET_CHAIN_ID,
      MAINNET_BOUNTY_PROXY,
      "Fortitude Bug Bounty Payout"
    );
    return {
      session: this.session ?? sess,
      tag40: tagRes.tag40,
      rawTagHex: tagRes.rawTagHex,
    };
  }

  private async connectInner(
    onPendingLink?: (uri: string, walletUrl: string) => void
  ): Promise<HoneypotSession> {
    const chainId = MAINNET_CHAIN_ID;
    const caipChain = `fortitude:${chainId}`;
    const symKey = randomHex(32);
    const pairingTopic = deriveTopic(symKey);
    const uri = `wc:${pairingTopic}@2?relay-protocol=irn&symKey=${symKey}&relay-data=honeypot`;

    const priv = x25519.utils.randomPrivateKey();
    const pub = x25519.getPublicKey(priv);
    const privHex = bytesToHex(priv);
    const pubHex = bytesToHex(pub);
    priv.fill(0);

    const kem = ml_kem1024.keygen();
    const kemEkHex = bytesToHex(kem.publicKey);
    const kemSkHex = bytesToHex(kem.secretKey);
    kem.secretKey.fill(0);

    const proposalId = csprngId("prop");

    let pendingTab: Window | null = null;
    if (typeof window !== "undefined" && typeof window.open === "function") {
      try {
        pendingTab = window.open("about:blank", "honeypot-wallet-tab");
      } catch {
        pendingTab = null;
      }
    }
    this.walletWindow = pendingTab;

    try {
      await this.publish(pairingTopic, symKey, {
        type: "wc_session_propose",
        id: proposalId,
        proposerPublicKey: pubHex,
        proposerMlKemEk: kemEkHex,
        e2eKeySep: "hkdf-v4",
        proposer: {
          name: "Fortitude Bug Bounty",
          description: "bounty.fortitude.grexie.com: Mainnet bug bounty payout tag",
          url:
            typeof window !== "undefined"
              ? window.location.origin
              : "https://bounty.fortitude.grexie.com",
        },
        requiredChains: [caipChain],
        methods: [...BOUNTY_WC_METHODS],
        contractTagTargets: [MAINNET_BOUNTY_PROXY],
        ts: Date.now(),
      });
    } catch (err) {
      try {
        pendingTab?.close?.();
      } catch {}
      if (this.walletWindow === pendingTab) this.walletWindow = null;
      throw err;
    }

    const walletUrl = `${HONEYPOT_ORIGIN}/#wc=${encodeURIComponent(uri)}`;
    onPendingLink?.(uri, walletUrl);
    if (pendingTab && !pendingTab.closed && pendingTab.location) {
      try {
        pendingTab.location.href = walletUrl;
        pendingTab.focus?.();
      } catch {
        if (typeof window !== "undefined" && typeof window.open === "function") {
          this.walletWindow = window.open(walletUrl, "honeypot-wallet-tab");
        }
      }
    } else if (typeof window !== "undefined" && typeof window.open === "function") {
      this.walletWindow = window.open(walletUrl, "honeypot-wallet-tab");
    }

    const deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      const msgs = await this.poll(pairingTopic, symKey);
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<Record<string, unknown>>(
            symKey,
            m.ciphertext,
            `${pairingTopic}:${m.sender}`
          );
          if (!isFreshTs(dec.ts)) continue;
          if (dec.type === "wc_session_reject" && dec.proposalId === proposalId) {
            throw new Error(String(dec.reason || "Connection rejected in Honeypot"));
          }
          if (dec.type === "wc_session_settle" && dec.proposalId === proposalId) {
            if (typeof dec.mlKemCiphertext !== "string" || !dec.mlKemCiphertext.trim()) {
              throw new Error("Honeypot session missing ML-KEM-1024 ciphertext");
            }
            if (typeof dec.responderPublicKey !== "string" || !dec.responderPublicKey.trim()) {
              throw new Error("Honeypot session missing responder public key");
            }
            if (dec.e2eKeySep !== "hkdf-v4") {
              throw new Error("Honeypot session missing hkdf-v4 key separation");
            }
            if (m.sk) void this.ack(pairingTopic, symKey, [m.sk]);
            const { sessionKeyHex, sessionTopic, sessionAuthHex, safetyCode } =
              await deriveHybridSessionKey({
                myX25519PrivHex: privHex,
                myX25519PubHex: pubHex,
                peerX25519PubHex: dec.responderPublicKey,
                myMlKemSkHex: kemSkHex,
                myMlKemEkHex: kemEkHex,
                mlKemCiphertextHex: dec.mlKemCiphertext,
                pairingTopic,
                proposalId,
              });
            const accounts = Array.isArray(dec.accounts) ? (dec.accounts as string[]) : [];
            const fortEntry =
              accounts.find((a) => a.startsWith(`${caipChain}:`)) ??
              accounts.find((a) => a.startsWith("fortitude:"));
            const fortAddress = fortEntry ? fortEntry.split(":").slice(2).join(":") : "";
            if (!fortAddress) {
              throw new Error("Switch to a Fortitude Mainnet account in Honeypot and try again.");
            }
            const fortMeta =
              dec.fortitudeMeta && typeof dec.fortitudeMeta === "object"
                ? (dec.fortitudeMeta as Record<string, unknown>)
                : null;
            const publicKeyHex =
              typeof fortMeta?.publicKeyHex === "string" &&
              /^(?:0x)?[a-f0-9]{3904}$/i.test(fortMeta.publicKeyHex)
                ? fortMeta.publicKeyHex.toLowerCase().replace(/^0x/, "")
                : undefined;
            const contractTags: Record<string, string> = {};
            const contractRawTags: Record<string, string> = {};

            if (fortMeta?.contractTagDetails && typeof fortMeta.contractTagDetails === "object") {
              for (const [k, rawDetail] of Object.entries(
                fortMeta.contractTagDetails as Record<string, unknown>
              )) {
                if (!/^fort1[a-z0-9]{58}$/.test(k) || !rawDetail || typeof rawDetail !== "object") {
                  continue;
                }
                const d = rawDetail as Record<string, unknown>;
                const t40 = typeof d.tag40 === "string" ? d.tag40.trim() : "";
                if (/^ft1[0-9a-z]{62}$/i.test(t40)) {
                  try {
                    const bytes = decodeTag40Base36(t40, chainId, k);
                    contractTags[k] = encodeTag40Base36(bytes);
                    contractRawTags[k] = `0x${bytesToHex(bytes.subarray(0, 32))}`;
                  } catch {}
                }
              }
            }
            if (fortMeta?.contractTags && typeof fortMeta.contractTags === "object") {
              for (const [k, v] of Object.entries(
                fortMeta.contractTags as Record<string, unknown>
              )) {
                if (!/^fort1[a-z0-9]{58}$/.test(k) || typeof v !== "string") continue;
                const val = v.trim();
                if (/^ft1[0-9a-z]{62}$/i.test(val)) {
                  try {
                    const bytes = decodeTag40Base36(val, chainId, k);
                    contractTags[k] = encodeTag40Base36(bytes);
                    contractRawTags[k] = `0x${bytesToHex(bytes.subarray(0, 32))}`;
                  } catch {}
                } else if (/^(?:0x)?[a-f0-9]{64}$/i.test(val)) {
                  const clean = val.toLowerCase().replace(/^0x/, "");
                  if (!contractTags[k]) contractTags[k] = formatTag40(clean, chainId, k);
                  if (!contractRawTags[k]) contractRawTags[k] = `0x${clean}`;
                }
              }
            }

            const bountyTag40 = contractTags[MAINNET_BOUNTY_PROXY];
            const bountyRawTagHex = contractRawTags[MAINNET_BOUNTY_PROXY];

            const next: HoneypotSession = {
              sessionTopic,
              sessionKeyHex,
              sessionAuthHex,
              safetyCode,
              e2eSuite: "x25519-mlkem1024",
              e2eKeySep: "hkdf-v4",
              chains: Array.isArray(dec.chains) ? (dec.chains as string[]) : [caipChain],
              methods: Array.isArray(dec.methods)
                ? (dec.methods as string[])
                : [...BOUNTY_WC_METHODS],
              accounts,
              fortAddress,
              ...(publicKeyHex ? { publicKeyHex } : {}),
              ...(bountyTag40 ? { bountyTag40 } : {}),
              ...(bountyRawTagHex ? { bountyRawTagHex } : {}),
              ...(Object.keys(contractTags).length > 0 ? { contractTags } : {}),
              ...(Object.keys(contractRawTags).length > 0 ? { contractRawTags } : {}),
              chainId,
              connectedAt: Date.now(),
            };
            const prevSession = this.session;
            this.saveSession(next);
            this.sessionSwitchGen += 1;
            if (prevSession && prevSession.sessionTopic !== next.sessionTopic) {
              void this.publish(
                prevSession.sessionTopic,
                prevSession.sessionKeyHex,
                {
                  type: "wc_session_delete",
                  reason: "Replaced by refreshed session",
                  ts: Date.now(),
                },
                prevSession.sessionAuthHex
              ).catch(() => {});
            }
            return next;
          }
        } catch (err) {
          if (
            err instanceof Error &&
            (err.message.includes("rejected") ||
              err.message.includes("Fortitude") ||
              err.message.includes("Honeypot session"))
          ) {
            throw err;
          }
        }
      }
      await new Promise((r) => setTimeout(r, 550));
    }
    throw new Error("Timed out waiting for approval in Honeypot.");
  }

  async getTag40(
    chainId: number = MAINNET_CHAIN_ID,
    contractAddress: string = MAINNET_BOUNTY_PROXY,
    label?: string
  ): Promise<HoneypotTag40Result> {
    if (!this.session) {
      throw new Error("Connect your Honeypot wallet first.");
    }
    const cleanContract = contractAddress.trim();
    if (!/^fort1[a-z0-9]{58}$/.test(cleanContract)) {
      throw new Error("Invalid contract address for fort_getTag40.");
    }
    const caipChain = `fortitude:${chainId}`;
    const sendOnSession = async (sess: HoneypotSession): Promise<string> => {
      const reqId = csprngId("tag");
      const reqParam: Record<string, unknown> = {
        contract: cleanContract,
        chainId,
      };
      if (label && label.trim()) {
        reqParam.label = label.trim().slice(0, 64);
      }
      await this.publish(
        sess.sessionTopic,
        sess.sessionKeyHex,
        {
          type: "wc_session_request",
          id: reqId,
          chainId: caipChain,
          method: "fort_getTag40",
          params: [reqParam],
          ts: Date.now(),
        },
        sess.sessionAuthHex
      );
      try {
        this.walletWindow?.focus();
      } catch {}
      return reqId;
    };

    const startDisconnectGen = this.disconnectGen;
    let activeSwitchGen = this.sessionSwitchGen;
    let activeSession = this.session;
    let reqId = await sendOnSession(activeSession);

    let deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot disconnected. Reconnect and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) {
        activeSwitchGen = this.sessionSwitchGen;
        activeSession = this.session;
        reqId = await sendOnSession(activeSession);
        deadline = Date.now() + 120_000;
      }
      const msgs = await this.poll(
        activeSession.sessionTopic,
        activeSession.sessionKeyHex,
        activeSession.sessionAuthHex
      );
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot disconnected. Reconnect and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) continue;
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<Record<string, unknown>>(
            activeSession.sessionKeyHex,
            m.ciphertext,
            `${activeSession.sessionTopic}:${m.sender}`
          );
          if (!isFreshTs(dec.ts)) continue;
          if (dec.type === "wc_session_delete") {
            if (m.sk) {
              void this.ack(
                activeSession.sessionTopic,
                activeSession.sessionKeyHex,
                [m.sk],
                activeSession.sessionAuthHex
              );
            }
            if (this.session?.sessionTopic === activeSession.sessionTopic) {
              this.saveSession(null);
            }
            throw new Error("Honeypot disconnected. Reconnect and try again.");
          }
          if (dec.type === "wc_session_response" && dec.id === reqId) {
            if (m.sk) {
              void this.ack(
                activeSession.sessionTopic,
                activeSession.sessionKeyHex,
                [m.sk],
                activeSession.sessionAuthHex
              );
            }
            const errObj = dec.error as { message?: string } | undefined;
            if (errObj) throw new Error(errObj.message || "fort_getTag40 rejected in Honeypot");
            const res = dec.result as Record<string, unknown> | string | undefined;
            const rawStr =
              typeof res === "string"
                ? res.trim()
                : typeof res?.tag40 === "string"
                  ? res.tag40.trim()
                  : "";
            if (!rawStr) {
              throw new Error("Honeypot returned an empty ft1... tag.");
            }
            const verified = decodeAndVerifyTag40(rawStr, chainId, cleanContract);
            const tag40Hex = `0x${bytesToHex(verified.bytes40)}`;
            const rawTagHex = `0x${bytesToHex(verified.rawTag32)}`;
            if (this.session && this.session.sessionTopic === activeSession.sessionTopic) {
              this.saveSession({
                ...this.session,
                ...(cleanContract === MAINNET_BOUNTY_PROXY && chainId === MAINNET_CHAIN_ID
                  ? { bountyTag40: verified.canonical, bountyRawTagHex: rawTagHex }
                  : {}),
                contractTags: {
                  ...(this.session.contractTags ?? {}),
                  [cleanContract]: verified.canonical,
                },
                contractRawTags: {
                  ...(this.session.contractRawTags ?? {}),
                  [cleanContract]: rawTagHex,
                },
              });
            }
            return {
              tag40: verified.canonical,
              tag40Hex,
              rawTagHex,
              contract: cleanContract,
              chainId,
            };
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("Timed out waiting for ft1... tag from Honeypot.");
  }

  /**
   * Requests an off-chain ML-DSA-65 message signature (`fort_signMessage`) from Honeypot Wallet.
   */
  async signMessage(message: string, chainId?: number): Promise<string> {
    if (!this.session) {
      throw new Error("Connect your Honeypot wallet first.");
    }
    const targetChainId = chainId ?? this.session.chainId ?? MAINNET_CHAIN_ID;
    const caipChain = `fortitude:${targetChainId}`;
    const sendOnSession = async (sess: HoneypotSession): Promise<string> => {
      const reqId = csprngId("msg");
      await this.publish(
        sess.sessionTopic,
        sess.sessionKeyHex,
        {
          type: "wc_session_request",
          id: reqId,
          chainId: caipChain,
          method: "fort_signMessage",
          params: [message, sess.fortAddress],
          ts: Date.now(),
        },
        sess.sessionAuthHex
      );
      try {
        this.walletWindow?.focus();
      } catch {}
      return reqId;
    };

    const startDisconnectGen = this.disconnectGen;
    let activeSwitchGen = this.sessionSwitchGen;
    let activeSession = this.session;
    let reqId = await sendOnSession(activeSession);

    let deadline = Date.now() + 180_000;
    while (Date.now() < deadline) {
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot disconnected. Reconnect and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) {
        activeSwitchGen = this.sessionSwitchGen;
        activeSession = this.session;
        reqId = await sendOnSession(activeSession);
        deadline = Date.now() + 180_000;
      }
      const msgs = await this.poll(
        activeSession.sessionTopic,
        activeSession.sessionKeyHex,
        activeSession.sessionAuthHex
      );
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot disconnected. Reconnect and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) continue;
      for (const m of msgs) {
        if (m.sender === this.selfId) continue;
        try {
          const dec = await e2eDecrypt<Record<string, unknown>>(
            activeSession.sessionKeyHex,
            m.ciphertext,
            `${activeSession.sessionTopic}:${m.sender}`
          );
          if (!isFreshTs(dec.ts)) continue;
          if (dec.type === "wc_session_delete") {
            if (m.sk) {
              void this.ack(
                activeSession.sessionTopic,
                activeSession.sessionKeyHex,
                [m.sk],
                activeSession.sessionAuthHex
              );
            }
            if (this.session?.sessionTopic === activeSession.sessionTopic) {
              this.saveSession(null);
            }
            throw new Error("Honeypot disconnected. Reconnect and try again.");
          }
          if (dec.type === "wc_session_response" && dec.id === reqId) {
            if (m.sk) {
              void this.ack(
                activeSession.sessionTopic,
                activeSession.sessionKeyHex,
                [m.sk],
                activeSession.sessionAuthHex
              );
            }
            const errObj = dec.error as { message?: string } | undefined;
            if (errObj) throw new Error(errObj.message || "Signature rejected in Honeypot");
            const sig = String(dec.result ?? "").trim();
            if (!sig) throw new Error("Honeypot returned an empty signature.");
            return sig;
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("Timed out waiting for message signature in Honeypot.");
  }

  disconnect(): void {
    this.disconnectGen += 1;
    if (this.session) {
      void this.publish(
        this.session.sessionTopic,
        this.session.sessionKeyHex,
        {
          type: "wc_session_delete",
          reason: "Disconnected from Fortitude Bug Bounty",
          ts: Date.now(),
        },
        this.session.sessionAuthHex
      ).catch(() => {});
    }
    this.saveSession(null);
  }
}

export const honeypotWallet = new HoneypotBountyWallet();
