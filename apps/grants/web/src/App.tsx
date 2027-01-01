import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { formatErrorDetails } from "./analytics/consoleSanitizer";
import {
  advanceSnapshotVestingOnBlock,
  buildEmptySnapshot,
  fetchBlockHeaderTimestamp,
  fetchDaoSnapshot,
  fetchServerConfig,
  fetchSponsorAuthToken,
  getSavedDaoContract,
  lookupCallerTagByDisplayAddr,
  setSavedDaoContract,
  waitForTxReceipt,
} from "./api/daoClient";
import { subscribeFortitudeHead, type WsStreamStatus } from "./api/wsClient";
import {
  NETWORKS,
  type DaoStateSnapshot,
  type L1SponsorStatus,
  type NetworkId,
} from "./api/types";
import {
  clearDiscussionToken,
  ensureDiscussionSession,
  isWaitingForDiscussionSignIn,
} from "./api/commentsApi";
import {
  computeL1SponsorTelemetry,
  isSponsorAllowlistedCalldata,
  normalizeTag40Str,
} from "./codec/fip4";
import { Layout } from "./components/Layout";
import { OverviewPage } from "./pages/OverviewPage";
import { ProposalsPage } from "./pages/ProposalsPage";
import { ApplyPage } from "./pages/ApplyPage";
import { SponsoredPage } from "./pages/SponsoredPage";
import { ReputationPage } from "./pages/ReputationPage";
import { McpWalletAuthPage } from "./pages/McpWalletAuthPage";
import {
  honeypotWallet,
  type HoneypotPayoutSlotSpec,
  type HoneypotSession,
} from "./wallet/honeypot";

export const App: React.FC = () => {
  const [chainId, setChainId] = useState<NetworkId>(4314);
  const [serverContracts, setServerContracts] = useState<Partial<Record<NetworkId, string>>>({});
  const [daoContract, setDaoContract] = useState<string>(
    () => getSavedDaoContract(4314) || NETWORKS[4314].defaultDaoContract
  );
  const [snapshot, setSnapshot] = useState<DaoStateSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [wsStatus, setWsStatus] = useState<WsStreamStatus>("connecting");
  const hydratedKeyRef = useRef<string>("");
  const hydratedHeightRef = useRef<number>(0);
  const liveChainIdRef = useRef<NetworkId | null>(null);
  const lastStateRootRef = useRef<string>("");
  const reloadInFlightRef = useRef<boolean>(false);
  const reloadQueuedRef = useRef<boolean>(false);
  const initialRetryCountRef = useRef<number>(0);
  const initialRetryTimerRef = useRef<number | null>(null);

  const [walletSession, setWalletSession] = useState<HoneypotSession | null>(
    () => honeypotWallet.session
  );
  const [sponsorStatus, setSponsorStatus] = useState<L1SponsorStatus | null>(null);
  const [myCallerTag, setMyCallerTag] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [pendingLink, setPendingLink] = useState<{ uri: string; url: string } | null>(null);
  const [walletError, setWalletError] = useState<string | null>(null);

  const [dark, setDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("fortitude_grants:theme");
      if (saved) return saved === "dark";
    } catch {}
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("fortitude_grants:theme", dark ? "dark" : "light");
    } catch {}
  }, [dark]);

  useEffect(() => {
    void fetchServerConfig().then(({ daoContracts }) => {
      setServerContracts(daoContracts);
      const local = getSavedDaoContract(chainId);
      if (!local) {
        setDaoContract(daoContracts[chainId] || NETWORKS[chainId].defaultDaoContract || "");
      }
    });
    void fetch(`/api/sponsor/status?chain=${chainId}`, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setSponsorStatus(data))
      .catch((e: unknown) => {
        console.error("[grants:app] fetchSponsorStatus failed", { chainId, ...formatErrorDetails(e) });
        setSponsorStatus(null);
      });
  }, [chainId]);

  const reloadState = useCallback(
    async (opts?: { force?: boolean }) => {
      if (!NETWORKS[chainId].live) {
        liveChainIdRef.current = null;
        setLoadError(null);
        setSnapshot(buildEmptySnapshot(chainId));
        return;
      }
      if (reloadInFlightRef.current) {
        reloadQueuedRef.current = true;
        return;
      }
      reloadInFlightRef.current = true;
      const scopeKey = `${chainId}:${daoContract}`;
      let scheduleInitialRetry = false;
      try {
        const snap = await fetchDaoSnapshot(chainId, daoContract);
        void fetch(`/api/sponsor/status?chain=${chainId}`, { cache: "no-store" })
          .then((r) => (r.ok ? r.json() : null))
          .then((data) => {
            if (data) setSponsorStatus(data);
          })
          .catch((e: unknown) => {
            console.error("[grants:app] refreshSponsorStatus failed", { chainId, ...formatErrorDetails(e) });
          });
        if (snap.isLive) {
          initialRetryCountRef.current = 0;
          setLoadError(null);
          liveChainIdRef.current = chainId;
          hydratedKeyRef.current = scopeKey;
          hydratedHeightRef.current = Math.max(hydratedHeightRef.current, snap.blockHeight);
          setSnapshot(snap);
        } else {
          // Never flash empty or dummy data on a live network while initial RPC hydration is still retrying.
          const hadLiveForChain = liveChainIdRef.current === chainId;
          if (!hadLiveForChain) {
            setSnapshot(null);
            if (initialRetryCountRef.current < 3) {
              initialRetryCountRef.current += 1;
              scheduleInitialRetry = true;
            } else {
              setLoadError(
                `Unable to sync live Fortitude Grants DAO state from ${NETWORKS[chainId].name} RPC.`
              );
            }
          }
        }
        const directTag = normalizeTag40Str(
          walletSession?.contractTags?.[daoContract],
          chainId,
          daoContract
        );
        if (directTag) {
          setMyCallerTag(directTag);
        } else if (walletSession?.fortAddress && daoContract && snap.isLive) {
          const tag = await lookupCallerTagByDisplayAddr(
            chainId,
            daoContract,
            walletSession.fortAddress
          ).catch((e: unknown) => {
            console.error("[grants:app] lookupCallerTagByDisplayAddr failed", { chainId, ...formatErrorDetails(e) });
            return null;
          });
          setMyCallerTag(normalizeTag40Str(tag, chainId, daoContract));
        } else if (snap.isLive) {
          setMyCallerTag(null);
        }
      } finally {
        reloadInFlightRef.current = false;
        if (reloadQueuedRef.current) {
          reloadQueuedRef.current = false;
          void reloadState();
        } else if (scheduleInitialRetry) {
          if (initialRetryTimerRef.current !== null) {
            window.clearTimeout(initialRetryTimerRef.current);
          }
          initialRetryTimerRef.current = window.setTimeout(() => {
            initialRetryTimerRef.current = null;
            void reloadState({ force: opts?.force });
          }, 1200);
        }
      }
    },
    [chainId, daoContract, walletSession?.fortAddress, walletSession?.contractTags]
  );

  // 1. Initial REST hydration whenever chain, contract, or wallet changes.
  useEffect(() => {
    hydratedHeightRef.current = 0;
    lastStateRootRef.current = "";
    initialRetryCountRef.current = 0;
    setLoadError(null);
    if (initialRetryTimerRef.current !== null) {
      window.clearTimeout(initialRetryTimerRef.current);
      initialRetryTimerRef.current = null;
    }
    if (!NETWORKS[chainId].live) {
      liveChainIdRef.current = null;
      setSnapshot(buildEmptySnapshot(chainId));
      return;
    }
    if (liveChainIdRef.current !== chainId) {
      liveChainIdRef.current = null;
    }
    // Clear stale snapshot from another network so we never flash old or dummy data before live load
    setSnapshot((prev) => (prev && prev.chainId === chainId && prev.isLive ? prev : null));
    void reloadState({ force: true });
    return () => {
      if (initialRetryTimerRef.current !== null) {
        window.clearTimeout(initialRetryTimerRef.current);
        initialRetryTimerRef.current = null;
      }
    };
  }, [chainId, reloadState]);

  // 2. Real-time updates via WebSocket (/ws) — no periodic REST polling loop.
  useEffect(() => {
    let cancelled = false;
    let debounceTimer: number | null = null;
    let latestIdleWsHeight = 0;
    const unsubscribe = subscribeFortitudeHead(chainId, {
      onStatus: setWsStatus,
      onHead: (ev) => {
        const nextHeight = Math.max(ev.height, ev.finalized_height);
        const rootChanged = Boolean(
          lastStateRootRef.current && ev.state_root !== lastStateRootRef.current
        );
        const alreadyHydrated = hydratedHeightRef.current > 0;
        lastStateRootRef.current = ev.state_root;

        // Ignore the initial WS head frame if REST hydration already loaded this or a newer block.
        if (alreadyHydrated && nextHeight <= hydratedHeightRef.current && !rootChanged) {
          return;
        }

        // For empty idle heartbeat blocks with unchanged state_root, advance BOTH tip height
        // and live FIP-101 vested balances directly on every new WebSocket block:
        // - Zero extra REST calls when the WS frame carries `timestamp_ms`
        // - Single lightweight `GET /rpc/block-header/<height>` fallback when `timestamp_ms` is absent
        if (alreadyHydrated && ev.tx_count === 0 && !rootChanged) {
          hydratedHeightRef.current = nextHeight;
          latestIdleWsHeight = Math.max(latestIdleWsHeight, nextHeight);
          if (ev.timestamp_ms !== undefined) {
            setSnapshot((prev) =>
              prev && prev.isLive && prev.chainId === chainId
                ? advanceSnapshotVestingOnBlock(prev, nextHeight, ev.timestamp_ms)
                : prev
            );
            return;
          }
          setSnapshot((prev) =>
            prev && prev.isLive && prev.chainId === chainId
              ? { ...prev, blockHeight: Math.max(prev.blockHeight, nextHeight) }
              : prev
          );
          const reqHeight = nextHeight;
          void fetchBlockHeaderTimestamp(chainId, reqHeight).then((hdrTs) => {
            if (cancelled || hdrTs === null || reqHeight < latestIdleWsHeight) return;
            setSnapshot((prev) =>
              prev && prev.isLive && prev.chainId === chainId
                ? advanceSnapshotVestingOnBlock(prev, reqHeight, hdrTs)
                : prev
            );
          });
          return;
        }

        // New transactions or state transition: coalesce bursts and re-hydrate via REST once.
        hydratedHeightRef.current = nextHeight;
        if (debounceTimer !== null) window.clearTimeout(debounceTimer);
        debounceTimer = window.setTimeout(() => {
          debounceTimer = null;
          void reloadState();
        }, 250);
      },
    });
    return () => {
      cancelled = true;
      if (debounceTimer !== null) window.clearTimeout(debounceTimer);
      unsubscribe();
    };
  }, [chainId, reloadState]);

  const handleChangeChain = (next: NetworkId) => {
    if (next === chainId) return;
    setChainId(next);
    const local = getSavedDaoContract(next);
    setDaoContract(local || serverContracts[next] || NETWORKS[next].defaultDaoContract || "");
  };

  const handleChangeDaoContract = (addr: string) => {
    setSavedDaoContract(chainId, addr);
    setDaoContract(addr);
  };

  const handleConnectWallet = async () => {
    setWalletError(null);
    setPendingLink(null);
    setConnecting(true);
    try {
      const sess = await honeypotWallet.connect(
        chainId,
        (uri, url) => {
          setPendingLink({ uri, url });
        },
        daoContract ? [daoContract] : undefined
      );
      const prevAddr = walletSession?.fortAddress?.toLowerCase();
      if (
        prevAddr &&
        prevAddr !== sess.fortAddress.toLowerCase() &&
        !isWaitingForDiscussionSignIn()
      ) {
        void clearDiscussionToken(walletSession?.fortAddress);
      }
      setWalletSession(sess);
      const directTag = normalizeTag40Str(sess.contractTags?.[daoContract], chainId, daoContract);
      if (directTag) setMyCallerTag(directTag);
      setPendingLink(null);
    } catch (e: unknown) {
      console.error("[grants:app] connectWallet failed", { chainId, ...formatErrorDetails(e) });
      setWalletError(e instanceof Error ? e.message : "Failed to connect Honeypot Wallet");
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnectWallet = () => {
    clearDiscussionToken(walletSession?.fortAddress);
    honeypotWallet.disconnect();
    setWalletSession(null);
    setMyCallerTag(null);
    setPendingLink(null);
  };

  const handleExecuteTx = async (
    _label: string,
    dataHex: string,
    attachedValueWei = 0n,
    payoutSlots?: HoneypotPayoutSlotSpec[]
  ): Promise<string | null> => {
    if (!walletSession) {
      throw new Error("Connect your Honeypot wallet first.");
    }
    if (!daoContract) {
      throw new Error(
        `No deployed FortitudeGrantsDAO contract address is configured for Chain ${chainId}. Click the Settings icon in the top bar to enter the deployed fort1... address.`
      );
    }
    if (!snapshot?.genesisHash) {
      throw new Error("Waiting for live Fortitude genesis_hash from RPC.");
    }
    const eligibleForSponsor = Boolean(
      attachedValueWei === 0n &&
        isSponsorAllowlistedCalldata(dataHex) &&
        sponsorStatus?.active &&
        sponsorStatus.chain_id === chainId &&
        sponsorStatus.sign_url &&
        sponsorStatus.dao_contract &&
        sponsorStatus.dao_contract.toLowerCase() === daoContract.toLowerCase()
    );
    // `[DAO-003]` Paymaster `/api/sponsor/sign` requires an authenticated Grants session bound to
    // the requesting `caller_tag`. Mint a short-lived scoped `gs_...` sponsor token from our
    // HttpOnly Grants session cookie (signing in once if needed) before enabling gas sponsorship.
    let sponsorAuthToken: string | undefined;
    const effectiveTag =
      myCallerTag ??
      normalizeTag40Str(walletSession.contractTags?.[daoContract], chainId, daoContract);
    if (eligibleForSponsor && effectiveTag) {
      let tok = await fetchSponsorAuthToken(chainId, effectiveTag);
      if (!tok && walletSession.publicKeyHex) {
        try {
          await ensureDiscussionSession(walletSession, chainId);
          tok = await fetchSponsorAuthToken(chainId, effectiveTag);
        } catch {
          tok = null;
        }
      }
      if (tok) sponsorAuthToken = tok;
    }
    const canSponsor = Boolean(eligibleForSponsor && sponsorAuthToken);
    const sponsorMaxGas =
      typeof sponsorStatus?.max_gas_limit === "number" && sponsorStatus.max_gas_limit >= 150_000
        ? sponsorStatus.max_gas_limit
        : 2_000_000;
    const txHash = await honeypotWallet.signAndSendContractCall({
      chainId,
      genesisHash: snapshot.genesisHash,
      contractAddress: daoContract,
      dataHex,
      attachedValueWei,
      gasLimit: canSponsor ? Math.min(2_000_000, sponsorMaxGas) : 2_000_000,
      sponsored: canSponsor,
      sponsorUrl: canSponsor ? sponsorStatus?.sign_url : undefined,
      sponsorAuthToken: canSponsor ? sponsorAuthToken : undefined,
      payoutSlots,
    });
    const receipt = await waitForTxReceipt(chainId, txHash);
    if (receipt && !receipt.success) {
      throw new Error(`Transaction reverted on-chain (${txHash}): ${receipt.status}`);
    }
    void reloadState({ force: true });
    window.setTimeout(() => void reloadState(), 1800);
    return txHash;
  };

  // `[DAO-001]` Keep DAO Pool 4 contract accounting strictly separated from L1 FIP-103 paymaster
  // telemetry — NEVER synthesize phantom DAO spend via `approvedAllocation - l1RemainingBudget`.
  const effectiveSnapshot = snapshot;

  // Live L1 paymaster spend shown alongside settled DAO fees in the top-bar Sponsored pill.
  const navSponsoredUsedWei = useMemo(() => {
    const settled = effectiveSnapshot?.pools[4]?.claimed ?? 0n;
    if (!effectiveSnapshot || !sponsorStatus) return settled;
    const matched = effectiveSnapshot.sponsoredContracts.find(
      (sc) =>
        sponsorStatus.dao_contract &&
        sc.targetContract.toLowerCase() === sponsorStatus.dao_contract.toLowerCase()
    );
    const cap =
      matched?.approvedAllocation ??
      BigInt(sponsorStatus.dao_grant?.approved_allocation || "0");
    const l1 = computeL1SponsorTelemetry(
      cap,
      sponsorStatus,
      matched?.targetContract ?? sponsorStatus.dao_contract,
      effectiveSnapshot.chainId
    );
    if (!l1) return settled;
    return l1.l1Spent > settled ? l1.l1Spent : settled;
  }, [effectiveSnapshot, sponsorStatus]);

  const myParticipant = useMemo(() => {
    if (!effectiveSnapshot || !myCallerTag) return null;
    return (
      effectiveSnapshot.participants.find(
        (p) => p.callerTag.toLowerCase() === myCallerTag.toLowerCase()
      ) ?? null
    );
  }, [effectiveSnapshot, myCallerTag]);

  if (!effectiveSnapshot) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F7F7F5] px-4 text-[13px] text-[#71717A] dark:bg-[#0C0D10] dark:text-[#8B949E]">
        {loadError ? (
          <div className="flex max-w-sm flex-col items-center gap-3 text-center">
            <img src="/logo.png" alt="Fortitude" className="h-7 w-7 rounded-full" />
            <p className="text-[#111113] dark:text-[#F4F4F5]">{loadError}</p>
            <button
              type="button"
              onClick={() => {
                initialRetryCountRef.current = 0;
                setLoadError(null);
                void reloadState({ force: true });
              }}
              className="fs-btn-primary"
            >
              Retry Sync
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-2.5">
            <img src="/logo.png" alt="Fortitude" className="h-6 w-6 rounded-full" />
            <span>Syncing Fortitude Grants DAO…</span>
          </div>
        )}
      </div>
    );
  }

  return (
    <BrowserRouter>
      <Layout
        chainId={chainId}
        onChangeChain={handleChangeChain}
        daoContract={daoContract}
        onChangeDaoContract={handleChangeDaoContract}
        snapshot={effectiveSnapshot}
        wsStatus={wsStatus}
        sponsoredSettledWei={navSponsoredUsedWei}
        walletSession={walletSession}
        myParticipant={myParticipant}
        connecting={connecting}
        pendingWalletLink={pendingLink}
        walletError={walletError}
        onConnectWallet={handleConnectWallet}
        onDisconnectWallet={handleDisconnectWallet}
        dark={dark}
        onToggleDark={() => setDark((d) => !d)}
      >
        <Routes>
          <Route path="/" element={<OverviewPage snapshot={effectiveSnapshot} />} />
          <Route
            path="/proposals"
            element={
              <ProposalsPage
                snapshot={effectiveSnapshot}
                l1SponsorStatus={sponsorStatus}
                walletSession={walletSession}
                myCallerTag={myCallerTag}
                myParticipant={myParticipant}
                onConnectWallet={handleConnectWallet}
                onExecuteTx={handleExecuteTx}
              />
            }
          />
          <Route
            path="/apply"
            element={
              <ApplyPage
                snapshot={effectiveSnapshot}
                walletSession={walletSession}
                myParticipant={myParticipant}
                onExecuteTx={handleExecuteTx}
              />
            }
          />
          <Route
            path="/sponsored"
            element={
              <SponsoredPage
                snapshot={effectiveSnapshot}
                l1SponsorStatus={sponsorStatus}
                walletSession={walletSession}
                onExecuteTx={handleExecuteTx}
              />
            }
          />
          <Route
            path="/reputation"
            element={
              <ReputationPage
                snapshot={effectiveSnapshot}
                walletSession={walletSession}
                myCallerTag={myCallerTag}
                myParticipant={myParticipant}
                onExecuteTx={handleExecuteTx}
              />
            }
          />
          <Route
            path="/auth/mcp"
            element={
              <McpWalletAuthPage
                chainId={chainId}
                walletSession={walletSession}
                myParticipant={myParticipant}
                onConnectWallet={handleConnectWallet}
              />
            }
          />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
};
