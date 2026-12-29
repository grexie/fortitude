import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import {
  fetchDaoSnapshot,
  fetchServerConfig,
  getSavedDaoContract,
  lookupCallerTagByDisplayAddr,
  normalizeTag32Hex,
  setSavedDaoContract,
} from "./api/daoClient";
import { subscribeFortitudeHead, type WsStreamStatus } from "./api/wsClient";
import { NETWORKS, type DaoStateSnapshot, type NetworkId } from "./api/types";
import { Layout } from "./components/Layout";
import { OverviewPage } from "./pages/OverviewPage";
import { ProposalsPage } from "./pages/ProposalsPage";
import { ApplyPage } from "./pages/ApplyPage";
import { SponsoredPage } from "./pages/SponsoredPage";
import { ReputationPage } from "./pages/ReputationPage";
import { honeypotWallet, type HoneypotSession } from "./wallet/honeypot";

export const App: React.FC = () => {
  const [chainId, setChainId] = useState<NetworkId>(4314);
  const [serverContracts, setServerContracts] = useState<Partial<Record<NetworkId, string>>>({});
  const [daoContract, setDaoContract] = useState<string>(
    () => getSavedDaoContract(4314) || NETWORKS[4314].defaultDaoContract
  );
  const [snapshot, setSnapshot] = useState<DaoStateSnapshot | null>(null);
  const [wsStatus, setWsStatus] = useState<WsStreamStatus>("connecting");
  const hydratedKeyRef = useRef<string>("");
  const hydratedHeightRef = useRef<number>(0);
  const lastStateRootRef = useRef<string>("");
  const reloadInFlightRef = useRef<boolean>(false);
  const reloadQueuedRef = useRef<boolean>(false);

  const [walletSession, setWalletSession] = useState<HoneypotSession | null>(
    () => honeypotWallet.session
  );
  const [sponsorStatus, setSponsorStatus] = useState<{
    enabled: boolean;
    active: boolean;
    chain_id: number;
    dao_contract?: string;
    sign_url?: string;
    remaining_budget?: string;
    epoch_spent?: string;
  } | null>(null);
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
      .catch(() => setSponsorStatus(null));
  }, [chainId]);

  const reloadState = useCallback(
    async (opts?: { force?: boolean }) => {
      if (reloadInFlightRef.current) {
        reloadQueuedRef.current = true;
        return;
      }
      reloadInFlightRef.current = true;
      const scopeKey = `${chainId}:${daoContract}`;
      try {
        const snap = await fetchDaoSnapshot(chainId, daoContract);
        setSnapshot((prev) => {
          // Never clobber an already-hydrated live snapshot for the same network/contract
          // if a background re-hydration encounters a transient network blip.
          if (
            !opts?.force &&
            prev &&
            prev.isLive &&
            !snap.isLive &&
            hydratedKeyRef.current === scopeKey
          ) {
            return prev;
          }
          hydratedKeyRef.current = scopeKey;
          if (snap.isLive) {
            hydratedHeightRef.current = Math.max(hydratedHeightRef.current, snap.blockHeight);
          }
          return snap;
        });
        const directTag = normalizeTag32Hex(walletSession?.contractTags?.[daoContract]);
        if (directTag) {
          setMyCallerTag(directTag);
        } else if (walletSession?.fortAddress && daoContract && snap.isLive) {
          const tag = await lookupCallerTagByDisplayAddr(
            chainId,
            daoContract,
            walletSession.fortAddress
          ).catch(() => null);
          setMyCallerTag(normalizeTag32Hex(tag));
        } else {
          setMyCallerTag(null);
        }
      } finally {
        reloadInFlightRef.current = false;
        if (reloadQueuedRef.current) {
          reloadQueuedRef.current = false;
          void reloadState();
        }
      }
    },
    [chainId, daoContract, walletSession?.fortAddress, walletSession?.contractTags]
  );

  // 1. Initial REST hydration whenever chain, contract, or wallet changes.
  useEffect(() => {
    hydratedHeightRef.current = 0;
    lastStateRootRef.current = "";
    // Clear stale snapshot from another network so we never flash old or dummy data before live load
    setSnapshot((prev) => (prev && prev.chainId === chainId ? prev : null));
    void reloadState({ force: true });
  }, [chainId, reloadState]);

  // 2. Real-time updates via WebSocket (/ws) — no periodic REST polling loop.
  useEffect(() => {
    let debounceTimer: number | null = null;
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

        // For empty idle heartbeat blocks with unchanged state_root, update tip height directly
        // from the WebSocket frame without making unnecessary REST calls.
        if (alreadyHydrated && ev.tx_count === 0 && !rootChanged) {
          hydratedHeightRef.current = nextHeight;
          setSnapshot((prev) =>
            prev && prev.isLive && prev.chainId === chainId
              ? { ...prev, blockHeight: nextHeight }
              : prev
          );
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
      if (debounceTimer !== null) window.clearTimeout(debounceTimer);
      unsubscribe();
    };
  }, [chainId, reloadState]);

  const handleChangeChain = (next: NetworkId) => {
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
      setWalletSession(sess);
      const directTag = normalizeTag32Hex(sess.contractTags?.[daoContract]);
      if (directTag) setMyCallerTag(directTag);
      setPendingLink(null);
    } catch (e: unknown) {
      setWalletError(e instanceof Error ? e.message : "Failed to connect Honeypot Wallet");
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnectWallet = () => {
    honeypotWallet.disconnect();
    setWalletSession(null);
    setMyCallerTag(null);
    setPendingLink(null);
  };

  const handleExecuteTx = async (
    _label: string,
    dataHex: string,
    attachedValueWei = 0n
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
    const canSponsor = Boolean(
      sponsorStatus?.active &&
        sponsorStatus.chain_id === chainId &&
        sponsorStatus.sign_url &&
        sponsorStatus.dao_contract &&
        sponsorStatus.dao_contract.toLowerCase() === daoContract.toLowerCase()
    );
    const txHash = await honeypotWallet.signAndSendContractCall({
      chainId,
      genesisHash: snapshot.genesisHash,
      contractAddress: daoContract,
      dataHex,
      attachedValueWei,
      gasLimit: 2_500_000,
      sponsored: canSponsor,
      sponsorUrl: canSponsor ? sponsorStatus?.sign_url : undefined,
    });
    window.setTimeout(() => void reloadState(), 1800);
    return txHash;
  };

  const effectiveSnapshot = useMemo(() => {
    if (!snapshot) return null;
    if (
      !sponsorStatus ||
      sponsorStatus.chain_id !== chainId ||
      !sponsorStatus.dao_contract
    ) {
      return snapshot;
    }
    const targetLower = sponsorStatus.dao_contract.toLowerCase();
    const epochSpent = sponsorStatus.epoch_spent ? BigInt(sponsorStatus.epoch_spent) : 0n;
    const remBudget = sponsorStatus.remaining_budget
      ? BigInt(sponsorStatus.remaining_budget)
      : null;
    const updatedContracts = snapshot.sponsoredContracts.map((sc) => {
      if (sc.targetContract.toLowerCase() !== targetLower) return sc;
      const fromRemaining =
        remBudget !== null && sc.approvedAllocation > remBudget
          ? sc.approvedAllocation - remBudget
          : 0n;
      let mergedSpent = sc.spentAmount;
      if (epochSpent > mergedSpent) mergedSpent = epochSpent;
      if (fromRemaining > mergedSpent) mergedSpent = fromRemaining;
      return mergedSpent === sc.spentAmount ? sc : { ...sc, spentAmount: mergedSpent };
    });
    const totalSettled = updatedContracts.reduce((sum, sc) => sum + sc.spentAmount, 0n);
    const pool4 = snapshot.pools[4];
    const nextClaimed = totalSettled > pool4.claimed ? totalSettled : pool4.claimed;
    if (
      nextClaimed === pool4.claimed &&
      updatedContracts.every((sc, i) => sc === snapshot.sponsoredContracts[i])
    ) {
      return snapshot;
    }
    return {
      ...snapshot,
      sponsoredContracts: updatedContracts,
      pools: {
        ...snapshot.pools,
        4: {
          ...pool4,
          claimed: nextClaimed,
        },
      },
    };
  }, [snapshot, sponsorStatus, chainId]);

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
      <div className="flex min-h-screen items-center justify-center bg-[#F7F7F5] text-[13px] text-[#71717A] dark:bg-[#0C0D10] dark:text-[#8B949E]">
        <div className="flex items-center gap-2.5">
          <img src="/logo.png" alt="Fortitude" className="h-6 w-6 rounded-full" />
          <span>Syncing Fortitude Grants DAO…</span>
        </div>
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
        sponsoredSettledWei={effectiveSnapshot.pools[4].claimed}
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
                walletSession={walletSession}
                myCallerTag={myCallerTag}
                myParticipant={myParticipant}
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
        </Routes>
      </Layout>
    </BrowserRouter>
  );
};
