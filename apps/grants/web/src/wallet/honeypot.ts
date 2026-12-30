/**
 * Honeypot End-to-End Encrypted WalletConnect v2 Client (`https://honeypot.grexie.com`)
 *
 * Implements Honeypot's exact cross-origin E2E protocol:
 * - Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM (`wcCrypto` compatible)
 * - Relay endpoints: `https://honeypot.grexie.com/api/wc/{publish,poll,ack}` + `wss://honeypot.grexie.com/ws/wc`
 * - Opens Honeypot in its own dedicated tab (`https://honeypot.grexie.com/#wc=<uri>`) so private
 *   keys, spend keys, and viewing keys NEVER leave Honeypot.
 * - Executes real Fortitude Plonky3 STARK shielded contract calls (`fort_signTransaction`) and
 *   ML-DSA-65 message signatures (`fort_signMessage`) on Maranaia (`fortitude:4314`) and Mainnet (`fortitude:4134`).
 */

import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import { bytesToHex, hexToBytes, toBase64Url } from "../codec/fip4";

export const HONEYPOT_ORIGIN = "https://honeypot.grexie.com";

const te = new TextEncoder();
const td = new TextDecoder();

const WC_MAX_SKEW_MS = 5 * 60 * 1000;
const SESSION_STORAGE_KEY = "fortitude_grants:honeypot_session:v1";

export const GRANTS_WC_METHODS = ["fort_signTransaction", "fort_signMessage"];

export interface HoneypotPayoutSlotSpec {
  byte_offset: number;
  encoding: "fip115_sealed";
  amount_base_units: string;
  memo?: string;
}

export interface HoneypotSession {
  sessionTopic: string;
  sessionKeyHex: string;
  safetyCode: string;
  chains: string[];
  methods: string[];
  accounts: string[]; // e.g. ["fortitude:4314:fort1..."]
  fortAddress: string; // fort1...
  publicKeyHex?: string; // 1952-byte ML-DSA-65 public key hex (for off-chain discussion sign-in)
  shieldedDisplayId?: string;
  contractTags?: Record<string, string>; // fort1... contract -> 0x<64-hex tag32>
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

function fromBase64Url(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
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

async function deriveSessionKey(
  myPrivHex: string,
  peerPubHex: string
): Promise<{ sessionKeyHex: string; sessionTopic: string; safetyCode: string }> {
  const priv = hexToBytes(myPrivHex);
  const peerPub = hexToBytes(peerPubHex);
  try {
    const shared = x25519.getSharedSecret(priv, peerPub);
    let nz = 0;
    for (let i = 0; i < shared.length; i++) nz |= shared[i];
    if (nz === 0) throw new Error("Rejected low-order X25519 peer public key");
    const hkdfKey = await crypto.subtle.importKey("raw", shared as BufferSource, "HKDF", false, [
      "deriveBits",
    ]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32),
        info: te.encode("honeypot:wc:e2e:v2"),
      },
      hkdfKey,
      256
    );
    const sessionKey = new Uint8Array(bits);
    const sessionKeyHex = bytesToHex(sessionKey);
    const sessionTopic = bytesToHex(sha256(sessionKey));
    const safetyDigest = bytesToHex(sha256(te.encode(`safety:${sessionTopic}`)));
    const safetyCode = `${safetyDigest.slice(0, 4)}-${safetyDigest.slice(4, 8)}`.toUpperCase();
    shared.fill(0);
    sessionKey.fill(0);
    return { sessionKeyHex, sessionTopic, safetyCode };
  } finally {
    priv.fill(0);
  }
}

async function e2eEncrypt(keyHex: string, payload: unknown, aad: string): Promise<string> {
  const keyBytes = hexToBytes(keyHex);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = te.encode(JSON.stringify(payload));
  try {
    const k = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "AES-GCM" }, false, [
      "encrypt",
    ]);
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
    const k = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "AES-GCM" }, false, [
      "decrypt",
    ]);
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
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(Date.now() - ts) <= WC_MAX_SKEW_MS;
}

export class HoneypotGrantsWallet {
  private readonly selfId = csprngId("grants");
  private readonly relayOrigin = HONEYPOT_ORIGIN;
  private walletWindow: Window | null = null;
  private activeConnect: Promise<HoneypotSession> | null = null;
  private disconnectGen = 0;
  private sessionSwitchGen = 0;
  private signCancelGen = 0;
  private signCancelWakeups = new Set<() => void>();
  public session: HoneypotSession | null = null;

  constructor() {
    this.session = this.loadSavedSession();
  }

  private loadSavedSession(): HoneypotSession | null {
    try {
      const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (!raw) return null;
      return JSON.parse(raw) as HoneypotSession;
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
  }

  private async publish(topic: string, keyHex: string, payload: Record<string, unknown>): Promise<void> {
    const id = csprngId("msg");
    const ts = Date.now();
    const aad = `${topic}:${this.selfId}`;
    const ciphertext = await e2eEncrypt(keyHex, { ...payload, envId: id }, aad);
    const auth = await deriveRelayAuth(keyHex);
    const res = await fetch(`${this.relayOrigin}/api/wc/publish`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id, topic, sender: this.selfId, ciphertext, ts, auth }),
    });
    if (!res.ok) {
      const err = new Error(`Honeypot relay publish failed (HTTP ${res.status})`);
      console.error("[grants:wallet] relayPublish failed", { status: res.status, reason: err.message });
      throw err;
    }
  }

  private async poll(topic: string, keyHex: string): Promise<RelayEnvelope[]> {
    const auth = await deriveRelayAuth(keyHex);
    const res = await fetch(`${this.relayOrigin}/api/wc/poll`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ topic, auth, limit: 40 }),
    });
    if (!res.ok) {
      console.error("[grants:wallet] relayPoll failed", { status: res.status, reason: `HTTP ${res.status}` });
      return [];
    }
    const data = (await res.json()) as { messages?: RelayEnvelope[] };
    return Array.isArray(data?.messages) ? data.messages : [];
  }

  private async ack(topic: string, keyHex: string, sks: string[]): Promise<void> {
    if (!sks.length) return;
    try {
      const auth = await deriveRelayAuth(keyHex);
      await fetch(`${this.relayOrigin}/api/wc/ack`, {
        method: "POST",
        credentials: "omit",
        cache: "no-store",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ topic, auth, sks }),
      });
    } catch (e: unknown) {
      console.error("[grants:wallet] relayAck failed", formatErrorDetails(e));
    }
  }

  async connect(
    chainId: number,
    onPendingLink?: (uri: string, walletUrl: string) => void,
    contractTagTargets?: string[]
  ): Promise<HoneypotSession> {
    if (this.activeConnect) {
      return this.activeConnect;
    }
    const run = this.connectInner(chainId, onPendingLink, contractTagTargets);
    this.activeConnect = run;
    try {
      return await run;
    } finally {
      if (this.activeConnect === run) {
        this.activeConnect = null;
      }
    }
  }

  private async connectInner(
    chainId: number,
    onPendingLink?: (uri: string, walletUrl: string) => void,
    contractTagTargets?: string[]
  ): Promise<HoneypotSession> {
    const symKey = randomHex(32);
    const pairingTopic = deriveTopic(symKey);
    const uri = `wc:${pairingTopic}@2?relay-protocol=irn&symKey=${symKey}&relay-data=honeypot`;
    const priv = x25519.utils.randomPrivateKey();
    const pub = x25519.getPublicKey(priv);
    const privHex = bytesToHex(priv);
    const pubHex = bytesToHex(pub);
    priv.fill(0);

    const proposalId = csprngId("prop");
    const caipChain = `fortitude:${chainId}`;
    const validTargets = (contractTagTargets ?? [])
      .map((t) => t.trim())
      .filter((t) => /^fort1[a-z0-9]{58}$/.test(t))
      .slice(0, 4);

    // Open the Honeypot tab SYNCHRONOUSLY inside the user-gesture call stack before awaiting
    // `publish(...)` so Safari/Chrome popup blockers never block `Reconnect Honeypot`.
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
        proposer: {
          name: "Fortitude Grants DAO",
          description: "grants.fortitude.grexie.com: On-chain reputation voting, grant applications & shielded payouts",
          url: typeof window !== "undefined" ? window.location.origin : "https://grants.fortitude.grexie.com",
        },
        requiredChains: [caipChain],
        methods: [...GRANTS_WC_METHODS],
        ...(validTargets.length > 0 ? { contractTagTargets: validTargets } : {}),
        ts: Date.now(),
      });
    } catch (err) {
      console.error("[grants:wallet] wcSessionPropose failed", { chainId, ...formatErrorDetails(err) });
      try {
        pendingTab?.close?.();
      } catch {}
      if (this.walletWindow === pendingTab) {
        this.walletWindow = null;
      }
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
            throw new Error(String(dec.reason || "Connection rejected in Honeypot Wallet"));
          }
          // `[DAO-015]` Bind settlement strictly to our `proposalId` before accepting.
          if (
            dec.type === "wc_session_settle" &&
            dec.proposalId === proposalId &&
            typeof dec.responderPublicKey === "string"
          ) {
            if (m.sk) void this.ack(pairingTopic, symKey, [m.sk]);
            const { sessionKeyHex, sessionTopic, safetyCode } = await deriveSessionKey(
              privHex,
              dec.responderPublicKey
            );
            const accounts = Array.isArray(dec.accounts) ? (dec.accounts as string[]) : [];
            const fortEntry =
              accounts.find((a) => a.startsWith(`${caipChain}:`)) ??
              accounts.find((a) => a.startsWith("fortitude:"));
            const fortAddress = fortEntry ? fortEntry.split(":").slice(2).join(":") : "";
            if (!fortAddress) {
              throw new Error(
                `Honeypot approved session without a Fortitude (${caipChain}) account. Switch to a Fortitude account in Honeypot.`
              );
            }
            const fortMeta =
              dec.fortitudeMeta && typeof dec.fortitudeMeta === "object"
                ? (dec.fortitudeMeta as Record<string, unknown>)
                : null;
            const shieldedDisplayId =
              typeof fortMeta?.shieldedDisplayId === "string" &&
              /^fort1[a-z0-9]{58}$/.test(fortMeta.shieldedDisplayId)
                ? fortMeta.shieldedDisplayId
                : undefined;
            const publicKeyHex =
              typeof fortMeta?.publicKeyHex === "string" &&
              /^(?:0x)?[a-f0-9]{3904}$/i.test(fortMeta.publicKeyHex)
                ? fortMeta.publicKeyHex.toLowerCase().replace(/^0x/, "")
                : undefined;
            const contractTags: Record<string, string> = {};
            if (fortMeta?.contractTags && typeof fortMeta.contractTags === "object") {
              for (const [k, v] of Object.entries(
                fortMeta.contractTags as Record<string, unknown>
              )) {
                if (
                  /^fort1[a-z0-9]{58}$/.test(k) &&
                  typeof v === "string" &&
                  /^(?:0x)?[a-f0-9]{64}$/i.test(v)
                ) {
                  const clean = v.toLowerCase().replace(/^0x/, "");
                  contractTags[k] = `0x${clean}`;
                }
              }
            }
            const next: HoneypotSession = {
              sessionTopic,
              sessionKeyHex,
              safetyCode,
              chains: Array.isArray(dec.chains) ? (dec.chains as string[]) : [caipChain],
              methods: Array.isArray(dec.methods) ? (dec.methods as string[]) : [...GRANTS_WC_METHODS],
              accounts,
              fortAddress,
              ...(publicKeyHex ? { publicKeyHex } : {}),
              ...(shieldedDisplayId ? { shieldedDisplayId } : {}),
              ...(Object.keys(contractTags).length > 0 ? { contractTags } : {}),
              chainId,
              connectedAt: Date.now(),
            };
            const prevSession = this.session;
            this.saveSession(next);
            this.sessionSwitchGen += 1;
            if (prevSession && prevSession.sessionTopic !== next.sessionTopic) {
              void this.publish(prevSession.sessionTopic, prevSession.sessionKeyHex, {
                type: "wc_session_delete",
                reason: "Replaced by refreshed Fortitude Grants DAO session",
                ts: Date.now(),
              }).catch((e: unknown) => {
                console.error("[grants:wallet] closeReplacedSession failed", formatErrorDetails(e));
              });
            }
            return next;
          }
        } catch (err) {
          if (err instanceof Error && (err.message.includes("rejected") || err.message.includes("Fortitude"))) {
            throw err;
          }
        }
      }
      await new Promise((r) => setTimeout(r, 550));
    }
    throw new Error("Timed out waiting for approval in the Honeypot Wallet tab.");
  }

  /**
   * Sends an E2E-encrypted `fort_signTransaction` contract call request to Honeypot Wallet.
   * Complies strictly with Honeypot `wcGuard.ts` (explicit chain_id, 64-hex genesis_hash, to, data, value, gas_limit).
   */
  async signAndSendContractCall(args: {
    chainId: number;
    genesisHash: string;
    contractAddress: string;
    dataHex: string;
    attachedValueWei?: bigint;
    gasLimit?: number;
    sponsored?: boolean;
    sponsorUrl?: string;
    payoutSlots?: HoneypotPayoutSlotSpec[];
  }): Promise<string> {
    if (!this.session) {
      throw new Error("Connect your Honeypot wallet before submitting transactions.");
    }
    const caipChain = `fortitude:${args.chainId}`;
    const sendOnSession = async (sess: HoneypotSession): Promise<string> => {
      const reqId = csprngId("req");
      const txObj: Record<string, unknown> = {
        chain_id: args.chainId,
        genesis_hash: args.genesisHash.replace(/^0x/i, "").toLowerCase(),
        from: sess.fortAddress,
        to: args.contractAddress,
        value: (args.attachedValueWei ?? 0n).toString(),
        data: args.dataHex.startsWith("0x") ? args.dataHex : `0x${args.dataHex}`,
        gas_limit: args.gasLimit ?? 1_500_000,
      };
      if (args.sponsored && args.sponsorUrl) {
        txObj.sponsored = true;
        txObj.sponsor_url = args.sponsorUrl;
      }
      if (args.payoutSlots && args.payoutSlots.length > 0) {
        txObj.payout_slots = args.payoutSlots;
      }
      await this.publish(sess.sessionTopic, sess.sessionKeyHex, {
        type: "wc_session_request",
        id: reqId,
        chainId: caipChain,
        method: "fort_signTransaction",
        params: [txObj],
        ts: Date.now(),
      });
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
        throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) {
        activeSwitchGen = this.sessionSwitchGen;
        activeSession = this.session;
        reqId = await sendOnSession(activeSession);
        deadline = Date.now() + 180_000;
      }
      const msgs = await this.poll(activeSession.sessionTopic, activeSession.sessionKeyHex);
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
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
            if (m.sk) void this.ack(activeSession.sessionTopic, activeSession.sessionKeyHex, [m.sk]);
            if (this.session?.sessionTopic === activeSession.sessionTopic) {
              this.saveSession(null);
            }
            throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
          }
          if (dec.type === "wc_session_response" && dec.id === reqId) {
            if (m.sk) void this.ack(activeSession.sessionTopic, activeSession.sessionKeyHex, [m.sk]);
            const errObj = dec.error as { message?: string } | undefined;
            if (errObj) throw new Error(errObj.message || "Transaction rejected in Honeypot");
            return String(dec.result ?? "");
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error("Timed out waiting for transaction confirmation in Honeypot.");
  }

  /**
   * Requests an off-chain domain-separated ML-DSA-65 message signature (`fort_signMessage`)
   * from Honeypot Wallet (0 gas, never touches funds).
   *
   * If the user reconnects Honeypot while this request is waiting (e.g. after closing/reloading
   * the Honeypot tab), automatically re-publishes the sign request onto the freshly established
   * session so the user approves once and never hits a "Wallet connection reset" dead-end.
   */
  async signMessage(chainId: number, message: string): Promise<string> {
    if (!this.session) {
      throw new Error("Connect your Honeypot wallet first.");
    }
    const caipChain = `fortitude:${chainId}`;
    const sendOnSession = async (sess: HoneypotSession): Promise<string> => {
      const reqId = csprngId("msg");
      await this.publish(sess.sessionTopic, sess.sessionKeyHex, {
        type: "wc_session_request",
        id: reqId,
        chainId: caipChain,
        method: "fort_signMessage",
        params: [message, sess.fortAddress],
        ts: Date.now(),
      });
      try {
        this.walletWindow?.focus();
      } catch {}
      return reqId;
    };

    const startDisconnectGen = this.disconnectGen;
    const startCancelGen = this.signCancelGen;
    let activeSwitchGen = this.sessionSwitchGen;
    let activeSession = this.session;
    let reqId = await sendOnSession(activeSession);

    const sleepOrCancel = (ms: number): Promise<void> =>
      new Promise((resolve) => {
        const wake = () => {
          clearTimeout(timer);
          this.signCancelWakeups.delete(wake);
          resolve();
        };
        const timer = setTimeout(wake, ms);
        this.signCancelWakeups.add(wake);
      });

    let deadline = Date.now() + 180_000;
    while (Date.now() < deadline) {
      if (this.signCancelGen !== startCancelGen) {
        const err = new Error("Sign-in cancelled.");
        err.name = "SignInCancelledError";
        throw err;
      }
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
      }
      if (this.sessionSwitchGen !== activeSwitchGen) {
        activeSwitchGen = this.sessionSwitchGen;
        activeSession = this.session;
        reqId = await sendOnSession(activeSession);
        deadline = Date.now() + 180_000;
      }
      const msgs = await this.poll(activeSession.sessionTopic, activeSession.sessionKeyHex);
      if (this.signCancelGen !== startCancelGen) {
        const err = new Error("Sign-in cancelled.");
        err.name = "SignInCancelledError";
        throw err;
      }
      if (this.disconnectGen !== startDisconnectGen || !this.session) {
        throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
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
            if (m.sk) void this.ack(activeSession.sessionTopic, activeSession.sessionKeyHex, [m.sk]);
            if (this.session?.sessionTopic === activeSession.sessionTopic) {
              this.saveSession(null);
            }
            throw new Error("Honeypot wallet disconnected — reconnect Honeypot and try again.");
          }
          if (dec.type === "wc_session_response" && dec.id === reqId) {
            if (m.sk) void this.ack(activeSession.sessionTopic, activeSession.sessionKeyHex, [m.sk]);
            const errObj = dec.error as { message?: string } | undefined;
            if (errObj) throw new Error(errObj.message || "Signature rejected in Honeypot");
            return String(dec.result ?? "");
          }
        } catch (err) {
          if (err instanceof Error && !err.message.includes("envelope")) throw err;
        }
      }
      await sleepOrCancel(500);
    }
    throw new Error("Timed out waiting for message signature in Honeypot.");
  }

  /**
   * Cancels any in-flight `signMessage` wait cleanly without disconnecting the wallet session.
   */
  cancelPendingSignMessage(): void {
    this.signCancelGen += 1;
    for (const wake of [...this.signCancelWakeups]) {
      wake();
    }
  }

  disconnect(): void {
    this.disconnectGen += 1;
    if (this.session) {
      void this.publish(this.session.sessionTopic, this.session.sessionKeyHex, {
        type: "wc_session_delete",
        reason: "User disconnected from Fortitude Grants DAO",
        ts: Date.now(),
      }).catch((e: unknown) => {
        console.error("[grants:wallet] disconnectNotify failed", formatErrorDetails(e));
      });
    }
    this.saveSession(null);
  }
}

export const honeypotWallet = new HoneypotGrantsWallet();
