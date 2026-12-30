/**
 * Fortitude WebSocket Head Subscriber (`wss://<rpc>/ws`).
 *
 * Implements initial-REST-hydration + WebSocket-driven live updates:
 * - Connects to Fortitude's native `/ws` BlockEvent stream (zero REST polling loops)
 * - Validates `chain_id`, `height`, and `finalized_height` on every frame
 * - Coalesces bursts and reconnects with jittered exponential backoff
 * - Re-syncs automatically on browser visibility restore or network online recovery
 */

import { NETWORKS, type NetworkId } from "./types";

export type WsStreamStatus = "connecting" | "live" | "reconnecting" | "offline";

export interface FortBlockEvent {
  event: string;
  chain_id: number;
  height: number;
  finalized_height: number;
  timestamp_ms?: number;
  state_root: string;
  accounts_root?: string;
  note_root?: string;
  nullifier_root?: string;
  tx_count: number;
}

export interface HeadSubscriptionCallbacks {
  onHead: (event: FortBlockEvent) => void;
  onStatus?: (status: WsStreamStatus) => void;
}

export function wsUrlForChain(chainId: NetworkId): string | null {
  const spec = NETWORKS[chainId];
  if (!spec || !spec.live || !spec.wsUrl) return null;
  return spec.wsUrl;
}

export function subscribeFortitudeHead(
  chainId: NetworkId,
  callbacks: HeadSubscriptionCallbacks
): () => void {
  const url = wsUrlForChain(chainId);
  if (!url || typeof WebSocket === "undefined") {
    callbacks.onStatus?.("offline");
    return () => {};
  }

  let closed = false;
  let ws: WebSocket | null = null;
  let reconnectTimer: number | null = null;
  let backoffMs = 1_000;
  let lastHeight = 0;
  let lastStateRoot = "";

  const setStatus = (status: WsStreamStatus) => {
    if (!closed) callbacks.onStatus?.(status);
  };

  const clearReconnect = () => {
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const scheduleReconnect = () => {
    if (closed) return;
    clearReconnect();
    setStatus("reconnecting");
    const jitter = 0.8 + Math.random() * 0.4;
    const delay = Math.round(backoffMs * jitter);
    backoffMs = Math.min(backoffMs * 2, 30_000);
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      if (!closed && document.visibilityState !== "hidden") {
        connect();
      }
    }, delay);
  };

  const connect = () => {
    if (closed) return;
    clearReconnect();
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    setStatus(lastHeight > 0 ? "reconnecting" : "connecting");

    let socket: WebSocket;
    try {
      socket = new WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }
    ws = socket;

    socket.onopen = () => {
      if (closed || ws !== socket) {
        socket.close();
        return;
      }
      backoffMs = 1_000;
      setStatus("live");
    };

    socket.onmessage = (msg) => {
      if (closed || ws !== socket || typeof msg.data !== "string") return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(msg.data);
      } catch {
        return;
      }
      if (!parsed || typeof parsed !== "object") return;
      const ev = parsed as Partial<FortBlockEvent>;
      if (
        ev.chain_id !== chainId ||
        typeof ev.height !== "number" ||
        !Number.isSafeInteger(ev.height) ||
        ev.height <= 0 ||
        typeof ev.finalized_height !== "number" ||
        !Number.isSafeInteger(ev.finalized_height) ||
        typeof ev.state_root !== "string"
      ) {
        return;
      }
      backoffMs = 1_000;
      setStatus("live");
      const height = Math.max(ev.height, ev.finalized_height);
      const changed = height > lastHeight || (height === lastHeight && ev.state_root !== lastStateRoot);
      if (!changed) return;
      lastHeight = height;
      lastStateRoot = ev.state_root;
      const tsMs =
        typeof ev.timestamp_ms === "number" &&
        Number.isSafeInteger(ev.timestamp_ms) &&
        ev.timestamp_ms > 0
          ? ev.timestamp_ms
          : undefined;
      callbacks.onHead({
        event: typeof ev.event === "string" ? ev.event : "head",
        chain_id: ev.chain_id,
        height: ev.height,
        finalized_height: ev.finalized_height,
        ...(tsMs !== undefined ? { timestamp_ms: tsMs } : {}),
        state_root: ev.state_root,
        accounts_root: ev.accounts_root,
        note_root: ev.note_root,
        nullifier_root: ev.nullifier_root,
        tx_count: typeof ev.tx_count === "number" && Number.isFinite(ev.tx_count) ? ev.tx_count : 0,
      });
    };

    socket.onerror = () => {
      // Browser fires onclose immediately after onerror; reconnect handled in onclose.
    };

    socket.onclose = () => {
      if (ws === socket) ws = null;
      if (!closed) {
        scheduleReconnect();
      }
    };
  };

  const onVisibleOrOnline = () => {
    if (closed || document.visibilityState === "hidden") return;
    if (!ws || ws.readyState === WebSocket.CLOSED) {
      backoffMs = 1_000;
      connect();
    }
  };

  document.addEventListener("visibilitychange", onVisibleOrOnline);
  window.addEventListener("online", onVisibleOrOnline);
  connect();

  return () => {
    closed = true;
    clearReconnect();
    document.removeEventListener("visibilitychange", onVisibleOrOnline);
    window.removeEventListener("online", onVisibleOrOnline);
    if (ws) {
      try {
        ws.onclose = null;
        ws.onerror = null;
        ws.onmessage = null;
        ws.close();
      } catch {}
      ws = null;
    }
  };
}
