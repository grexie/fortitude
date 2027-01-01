import { afterEach, describe, expect, it, vi } from "vitest";
import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { bytesToHex, hexToBytes, toBase64Url } from "../codec/fip4";
import { HoneypotGrantsWallet, type HoneypotSession } from "./honeypot";

const te = new TextEncoder();
const td = new TextDecoder();

function fromBase64Url(input: string): Uint8Array {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function encryptEnv(keyHex: string, payload: unknown, aad: string): Promise<string> {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const k = await crypto.subtle.importKey("raw", hexToBytes(keyHex) as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
  ]);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: te.encode(aad) as BufferSource },
    k,
    te.encode(JSON.stringify(payload)) as BufferSource
  );
  const out = new Uint8Array(1 + 12 + ct.byteLength);
  out[0] = 0x01;
  out.set(iv, 1);
  out.set(new Uint8Array(ct), 13);
  return toBase64Url(out);
}

async function decryptEnv<T = Record<string, unknown>>(
  keyHex: string,
  b64: string,
  aad: string
): Promise<T> {
  const raw = fromBase64Url(b64);
  const k = await crypto.subtle.importKey("raw", hexToBytes(keyHex) as BufferSource, { name: "AES-GCM" }, false, [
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
}

async function deriveHybridSessionKeyAsWallet(args: {
  walletPrivHex: string;
  walletPubHex: string;
  proposerPubHex: string;
  proposerMlKemEkHex: string;
  pairingTopic: string;
  proposalId: string;
}): Promise<{
  sessionKeyHex: string;
  sessionTopic: string;
  sessionAuthHex: string;
  mlKemCiphertextHex: string;
}> {
  const xShared = x25519.getSharedSecret(hexToBytes(args.walletPrivHex), hexToBytes(args.proposerPubHex));
  const encap = ml_kem1024.encapsulate(hexToBytes(args.proposerMlKemEkHex));
  const mlKemCiphertextHex = bytesToHex(encap.cipherText);
  const ikm = new Uint8Array(xShared.length + encap.sharedSecret.length);
  ikm.set(xShared, 0);
  ikm.set(encap.sharedSecret, xShared.length);
  const salt = sha256(
    te.encode(
      [
        "honeypot:wc:e2e:pq-v4-salt:v1",
        args.pairingTopic.trim().toLowerCase(),
        args.proposalId.trim(),
        args.proposerPubHex.trim().toLowerCase(),
        args.proposerMlKemEkHex.trim().toLowerCase(),
        args.walletPubHex.trim().toLowerCase(),
        mlKemCiphertextHex.trim().toLowerCase(),
      ].join("\n")
    )
  );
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
  return {
    sessionKeyHex: bytesToHex(new Uint8Array(encBits)),
    sessionTopic: bytesToHex(new Uint8Array(topicBits)),
    sessionAuthHex: bytesToHex(new Uint8Array(authBits)),
    mlKemCiphertextHex,
  };
}

describe("HoneypotGrantsWallet reconnect & signMessage hot-swap", () => {
  const origFetch = globalThis.fetch;
  const origWindow = (globalThis as Record<string, unknown>).window;
  const origSessionStorage = (globalThis as Record<string, unknown>).sessionStorage;

  afterEach(() => {
    globalThis.fetch = origFetch;
    if (origWindow === undefined) delete (globalThis as Record<string, unknown>).window;
    else (globalThis as Record<string, unknown>).window = origWindow;
    if (origSessionStorage === undefined) delete (globalThis as Record<string, unknown>).sessionStorage;
    else (globalThis as Record<string, unknown>).sessionStorage = origSessionStorage;
  });

  it("seamlessly re-publishes a pending fort_signMessage onto the new session after reconnect", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    (globalThis as Record<string, unknown>).window = {
      location: { origin: "https://grants.fortitude.grexie.com" },
      open: vi.fn(() => ({ focus: vi.fn() })),
    };

    const oldKey = "11".repeat(32);
    const oldTopic = bytesToHex(sha256(hexToBytes(oldKey)));
    const oldSession: HoneypotSession = {
      sessionTopic: oldTopic,
      sessionKeyHex: oldKey,
      safetyCode: "AAAA-BBBB",
      chains: ["fortitude:4314"],
      methods: ["fort_signTransaction", "fort_signMessage"],
      accounts: ["fortitude:4314:fort1oldaddress0000000000000000000000000000000000000000000000"],
      fortAddress: "fort1oldaddress0000000000000000000000000000000000000000000000",
      publicKeyHex: "aa".repeat(1952),
      chainId: 4314,
      connectedAt: Date.now() - 100_000,
    };
    store.set("fortitude_grants:honeypot_session:v1", JSON.stringify(oldSession));

    const mailboxes = new Map<string, Array<Record<string, unknown>>>();
    let newSessionKey = "";
    let newSessionTopic = "";
    const walletSenderId = "wallet_test_1";
    const newFortAddr = "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3";
    const newPubKeyHex = "bb".repeat(1952);
    let oldTopicDeleted = false;

    const settlePendingPairing = async (uri: string) => {
      const m = uri.match(/symKey=([0-9a-f]+)/i);
      if (!m) throw new Error("missing symKey");
      const symKey = m[1];
      const topic = bytesToHex(sha256(hexToBytes(symKey)));
      const list = mailboxes.get(topic) ?? [];
      for (const item of list) {
        const dec = await decryptEnv(symKey, String(item.ciphertext), `${topic}:${item.sender}`);
        if (dec.type === "wc_session_propose") {
          expect(typeof dec.proposerMlKemEk).toBe("string");
          expect(String(dec.proposerMlKemEk)).toMatch(/^[0-9a-f]{3136}$/i);
          expect(dec.e2eKeySep).toBe("hkdf-v4");
          const wPriv = x25519.utils.randomPrivateKey();
          const wPub = x25519.getPublicKey(wPriv);
          const derived = await deriveHybridSessionKeyAsWallet({
            walletPrivHex: bytesToHex(wPriv),
            walletPubHex: bytesToHex(wPub),
            proposerPubHex: String(dec.proposerPublicKey),
            proposerMlKemEkHex: String(dec.proposerMlKemEk),
            pairingTopic: topic,
            proposalId: String(dec.id),
          });
          expect(derived.sessionKeyHex).not.toBe(derived.sessionTopic);
          expect(derived.sessionKeyHex).not.toBe(derived.sessionAuthHex);
          expect(derived.sessionTopic).not.toBe(derived.sessionAuthHex);
          newSessionKey = derived.sessionKeyHex;
          newSessionTopic = derived.sessionTopic;
          const settleCt = await encryptEnv(
            symKey,
            {
              type: "wc_session_settle",
              proposalId: dec.id,
              responderPublicKey: bytesToHex(wPub),
              mlKemCiphertext: derived.mlKemCiphertextHex,
              e2eSuite: "x25519-mlkem1024",
              e2eKeySep: "hkdf-v4",
              accounts: [`fortitude:4314:${newFortAddr}`],
              chains: ["fortitude:4314"],
              methods: ["fort_signTransaction", "fort_signMessage"],
              fortitudeMeta: { publicKeyHex: newPubKeyHex },
              ts: Date.now(),
            },
            `${topic}:${walletSenderId}`
          );
          list.push({
            id: "msg_settle",
            topic,
            sender: walletSenderId,
            ciphertext: settleCt,
            ts: Date.now(),
            sk: "sk_settle",
          });
          return;
        }
      }
      throw new Error("wc_session_propose not found in pairing mailbox");
    };

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (url.endsWith("/api/wc/publish")) {
        const topic = String(body.topic);
        const list = mailboxes.get(topic) ?? [];
        list.push(body);
        mailboxes.set(topic, list);

        if (topic === oldTopic) {
          const dec = await decryptEnv(oldKey, String(body.ciphertext), `${topic}:${body.sender}`);
          if (dec.type === "wc_session_delete") {
            oldTopicDeleted = true;
          }
        } else if (newSessionTopic && topic === newSessionTopic) {
          const dec = await decryptEnv(newSessionKey, String(body.ciphertext), `${topic}:${body.sender}`);
          if (dec.type === "wc_session_request" && dec.method === "fort_signMessage") {
            expect((dec.params as string[])[1]).toBe(newFortAddr);
            const respCt = await encryptEnv(
              newSessionKey,
              {
                type: "wc_session_response",
                id: dec.id,
                result: "0xdeadbeef",
                ts: Date.now(),
              },
              `${topic}:${walletSenderId}`
            );
            list.push({
              id: "msg_resp",
              topic,
              sender: walletSenderId,
              ciphertext: respCt,
              ts: Date.now(),
              sk: "sk_resp",
            });
          }
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith("/api/wc/poll")) {
        const topic = String(body.topic);
        return new Response(JSON.stringify({ messages: mailboxes.get(topic) ?? [] }), {
          status: 200,
        });
      }
      if (url.endsWith("/api/wc/ack")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`unexpected fetch url: ${url}`);
    }) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    // 1. Start signMessage on the stale/dead oldSession (no reply ever arrives on oldTopic).
    const signPromise = wallet.signMessage(4314, "Sign in to Fortitude Grants DAO");

    // 2. While signMessage is waiting, reconnect Honeypot (without calling disconnect()).
    await new Promise((r) => setTimeout(r, 80));
    const reconnected = await wallet.connect(4314, (uri) => {
      void settlePendingPairing(uri);
    });
    expect(reconnected.fortAddress).toBe(newFortAddr);
    expect(reconnected.publicKeyHex).toBe(newPubKeyHex);

    // 3. The pending signMessage MUST hot-swap onto the new session and resolve with the signature!
    const sig = await signPromise;
    expect(sig).toBe("0xdeadbeef");
    expect(oldTopicDeleted).toBe(true);
  });

  it("aborts a pending signMessage cleanly when disconnect() is explicitly invoked", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    const key = "22".repeat(32);
    const topic = bytesToHex(sha256(hexToBytes(key)));
    store.set(
      "fortitude_grants:honeypot_session:v1",
      JSON.stringify({
        sessionTopic: topic,
        sessionKeyHex: key,
        safetyCode: "CCCC-DDDD",
        chains: ["fortitude:4314"],
        methods: ["fort_signMessage"],
        accounts: ["fortitude:4314:fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3"],
        fortAddress: "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
        chainId: 4314,
        connectedAt: Date.now(),
      })
    );
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ messages: [] }), { status: 200 })) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    const pending = wallet.signMessage(4314, "hello");
    await new Promise((r) => setTimeout(r, 80));
    wallet.disconnect();
    await expect(pending).rejects.toThrow(/disconnected/i);
  });

  it("opens about:blank synchronously before publish, navigates after publish, and closes tab on publish error", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };

    const events: string[] = [];
    const mockTab = {
      location: { href: "about:blank" },
      closed: false,
      focus: vi.fn(),
      close: vi.fn(() => {
        mockTab.closed = true;
      }),
    };
    const openSpy = vi.fn((url: string, target: string) => {
      events.push(`open:${url}:${target}`);
      return mockTab;
    });
    (globalThis as Record<string, unknown>).window = {
      location: { origin: "https://grants.fortitude.grexie.com" },
      open: openSpy,
    };

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      events.push(`fetch:${String(input)}`);
      return new Response("relay error", { status: 503 });
    }) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    await expect(wallet.connect(4314)).rejects.toThrow(/HTTP 503/);
    // Synchronous open MUST happen BEFORE the async fetch("/api/wc/publish")
    expect(events[0]).toBe("open:about:blank:honeypot-wallet-tab");
    expect(events[1]).toContain("/api/wc/publish");
    expect(mockTab.close).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledTimes(1);
  });

  it("cancels a pending signMessage cleanly without disconnecting the wallet session", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    const key = "33".repeat(32);
    const topic = bytesToHex(sha256(hexToBytes(key)));
    store.set(
      "fortitude_grants:honeypot_session:v1",
      JSON.stringify({
        sessionTopic: topic,
        sessionKeyHex: key,
        safetyCode: "EEEE-FFFF",
        chains: ["fortitude:4314"],
        methods: ["fort_signMessage"],
        accounts: ["fortitude:4314:fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3"],
        fortAddress: "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
        chainId: 4314,
        connectedAt: Date.now(),
      })
    );
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ messages: [] }), { status: 200 })) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    const pending = wallet.signMessage(4314, "hello");
    await new Promise((r) => setTimeout(r, 40));
    wallet.cancelPendingSignMessage();
    await expect(pending).rejects.toThrow(/cancelled/i);
    expect(wallet.session).not.toBeNull();
  });

  it("rejects wc_session_settle missing mandatory ML-KEM-1024 mlKemCiphertext (PQ-008)", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    (globalThis as Record<string, unknown>).window = {
      location: { origin: "https://grants.fortitude.grexie.com" },
      open: vi.fn(() => ({ focus: vi.fn(), location: { href: "" }, closed: false })),
    };

    const mailboxes = new Map<string, Array<Record<string, unknown>>>();
    const walletSenderId = "wallet_downgrade_attacker";
    let settled = false;

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (url.endsWith("/api/wc/publish")) {
        const topic = String(body.topic);
        const list = mailboxes.get(topic) ?? [];
        list.push(body);
        mailboxes.set(topic, list);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith("/api/wc/poll")) {
        const topic = String(body.topic);
        return new Response(JSON.stringify({ messages: mailboxes.get(topic) ?? [] }), { status: 200 });
      }
      if (url.endsWith("/api/wc/ack")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`unexpected fetch url: ${url}`);
    }) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    await expect(
      wallet.connect(4314, (uri) => {
        if (settled) return;
        settled = true;
        void (async () => {
          const symKey = uri.match(/symKey=([0-9a-f]+)/i)![1];
          const topic = bytesToHex(sha256(hexToBytes(symKey)));
          const list = mailboxes.get(topic) ?? [];
          const dec = await decryptEnv(symKey, String(list[0].ciphertext), `${topic}:${list[0].sender}`);
          const wPub = x25519.getPublicKey(x25519.utils.randomPrivateKey());
          const settleCt = await encryptEnv(
            symKey,
            {
              type: "wc_session_settle",
              proposalId: dec.id,
              responderPublicKey: bytesToHex(wPub),
              // Missing mlKemCiphertext -> classical downgrade attempt
              accounts: ["fortitude:4314:fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3"],
              chains: ["fortitude:4314"],
              methods: ["fort_signTransaction", "fort_signMessage"],
              ts: Date.now(),
            },
            `${topic}:${walletSenderId}`
          );
          list.push({
            id: "msg_downgrade",
            topic,
            sender: walletSenderId,
            ciphertext: settleCt,
            ts: Date.now(),
            sk: "sk_downgrade",
          });
        })();
      })
    ).rejects.toThrow(/PQ-008/);
  });

  it("[DAO-003] forwards sponsor_auth_token and sponsor_auth_header on sponsored fort_signTransaction calls", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    const key = "44".repeat(32);
    const topic = bytesToHex(sha256(hexToBytes(key)));
    const fortAddr = "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3";
    store.set(
      "fortitude_grants:honeypot_session:v1",
      JSON.stringify({
        sessionTopic: topic,
        sessionKeyHex: key,
        safetyCode: "1234-5678",
        chains: ["fortitude:4314"],
        methods: ["fort_signTransaction", "fort_signMessage"],
        accounts: [`fortitude:4314:${fortAddr}`],
        fortAddress: fortAddr,
        chainId: 4314,
        connectedAt: Date.now(),
      })
    );

    const mailboxes = new Map<string, Array<Record<string, unknown>>>();
    let capturedTx: Record<string, unknown> | null = null;
    const walletSenderId = "wallet_sponsor_test";
    const sponsorToken = `gs_${"ab".repeat(24)}`;

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (url.endsWith("/api/wc/publish")) {
        const t = String(body.topic);
        const list = mailboxes.get(t) ?? [];
        list.push(body);
        mailboxes.set(t, list);
        const dec = await decryptEnv(key, String(body.ciphertext), `${t}:${body.sender}`);
        if (dec.type === "wc_session_request" && dec.method === "fort_signTransaction") {
          capturedTx = (dec.params as Array<Record<string, unknown>>)[0];
          const respCt = await encryptEnv(
            key,
            {
              type: "wc_session_response",
              id: dec.id,
              result: "0x" + "99".repeat(32),
              ts: Date.now(),
            },
            `${t}:${walletSenderId}`
          );
          list.push({
            id: "msg_tx_resp",
            topic: t,
            sender: walletSenderId,
            ciphertext: respCt,
            ts: Date.now(),
            sk: "sk_tx_resp",
          });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith("/api/wc/poll")) {
        const t = String(body.topic);
        return new Response(JSON.stringify({ messages: mailboxes.get(t) ?? [] }), { status: 200 });
      }
      if (url.endsWith("/api/wc/ack")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`unexpected fetch url: ${url}`);
    }) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    const hash = await wallet.signAndSendContractCall({
      chainId: 4314,
      genesisHash: "aa".repeat(32),
      contractAddress: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      dataHex: "0x181cef6b010000000000000001",
      sponsored: true,
      sponsorUrl: "https://grants.fortitude.grexie.com/api/sponsor/sign",
      sponsorAuthToken: sponsorToken,
    });
    expect(hash).toBe("0x" + "99".repeat(32));
    expect(capturedTx).not.toBeNull();
    expect(capturedTx!.sponsored).toBe(true);
    expect(capturedTx!.sponsor_url).toBe("https://grants.fortitude.grexie.com/api/sponsor/sign");
    expect(capturedTx!.sponsor_auth_token).toBe(sponsorToken);
    expect(capturedTx!.sponsor_auth_header).toBe(`Bearer ${sponsorToken}`);
  });

  it("supports fort_getTag40 and verifies returned ft1... checksum against target contract and chain", async () => {
    const store = new Map<string, string>();
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    };
    const key = "55".repeat(32);
    const topic = bytesToHex(sha256(hexToBytes(key)));
    const fortAddr = "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3";
    const daoContract = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
    const expectedTag40 = "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l";
    store.set(
      "fortitude_grants:honeypot_session:v1",
      JSON.stringify({
        sessionTopic: topic,
        sessionKeyHex: key,
        safetyCode: "9876-5432",
        chains: ["fortitude:4314"],
        methods: ["fort_signTransaction", "fort_signMessage", "fort_getTag40"],
        accounts: [`fortitude:4314:${fortAddr}`],
        fortAddress: fortAddr,
        chainId: 4314,
        connectedAt: Date.now(),
      })
    );

    const mailboxes = new Map<string, Array<Record<string, unknown>>>();
    const walletSenderId = "wallet_tag40_test";
    let returnTag = expectedTag40;

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (url.endsWith("/api/wc/publish")) {
        const t = String(body.topic);
        const list = mailboxes.get(t) ?? [];
        list.push(body);
        mailboxes.set(t, list);
        const dec = await decryptEnv(key, String(body.ciphertext), `${t}:${body.sender}`);
        if (dec.type === "wc_session_request" && dec.method === "fort_getTag40") {
          const p = (dec.params as Array<Record<string, unknown>>)[0];
          expect(p.contract).toBe(daoContract);
          expect(p.chainId).toBe(4314);
          const respCt = await encryptEnv(
            key,
            {
              type: "wc_session_response",
              id: dec.id,
              result: {
                tag40: returnTag,
                contract: daoContract,
                chain_id: 4314,
              },
              ts: Date.now(),
            },
            `${t}:${walletSenderId}`
          );
          list.push({
            id: `msg_tag_resp_${list.length}`,
            topic: t,
            sender: walletSenderId,
            ciphertext: respCt,
            ts: Date.now(),
            sk: `sk_tag_${list.length}`,
          });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith("/api/wc/poll")) {
        const t = String(body.topic);
        return new Response(JSON.stringify({ messages: mailboxes.get(t) ?? [] }), { status: 200 });
      }
      if (url.endsWith("/api/wc/ack")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`unexpected fetch url: ${url}`);
    }) as typeof fetch;

    const wallet = new HoneypotGrantsWallet();
    const res = await wallet.getTag40(4314, daoContract, "FortitudeGrantsDAO");
    expect(res.tag40).toBe(expectedTag40);
    expect(res.contract).toBe(daoContract);
    expect(res.chainId).toBe(4314);
    expect(wallet.session?.contractTags?.[daoContract]).toBe(expectedTag40);

    // Wrong-contract tag40 (AdvisoryPool admin tag40 returned for DAO) MUST fail checksum verification!
    returnTag = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
    await expect(wallet.getTag40(4314, daoContract)).rejects.toThrow(/checksum mismatch/i);
  });
});
