import React, { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import {
  ChevronDown,
  ExternalLink,
  KeyRound,
  LogOut,
  Menu,
  Moon,
  Settings,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { formatFortMetric, shortHex } from "../codec/fip4";
import { HONEYPOT_ORIGIN, type HoneypotSession } from "../wallet/honeypot";
import {
  BUG_BOUNTY_PORTAL_URL,
  NETWORKS,
  type DaoStateSnapshot,
  type NetworkId,
  type ParticipantRecord,
} from "../api/types";
import type { WsStreamStatus } from "../api/wsClient";

interface LayoutProps {
  chainId: NetworkId;
  onChangeChain: (id: NetworkId) => void;
  daoContract: string;
  onChangeDaoContract: (addr: string) => void;
  snapshot: DaoStateSnapshot;
  wsStatus?: WsStreamStatus;
  sponsoredSettledWei?: bigint;
  walletSession: HoneypotSession | null;
  myParticipant: ParticipantRecord | null;
  connecting: boolean;
  pendingWalletLink: { uri: string; url: string } | null;
  walletError: string | null;
  onConnectWallet: () => void;
  onDisconnectWallet: () => void;
  dark: boolean;
  onToggleDark: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/proposals", label: "Proposals", end: false },
  { to: "/apply", label: "Apply", end: false },
  { to: "/sponsored", label: "Sponsored", end: false },
  { to: "/reputation", label: "Reputation", end: false },
];

export const Layout: React.FC<LayoutProps> = ({
  chainId,
  onChangeChain,
  daoContract,
  onChangeDaoContract,
  snapshot,
  wsStatus,
  sponsoredSettledWei = 0n,
  walletSession,
  myParticipant,
  connecting,
  pendingWalletLink,
  walletError,
  onConnectWallet,
  onDisconnectWallet,
  dark,
  onToggleDark,
  children,
}) => {
  const location = useLocation();
  const isHome = location.pathname === "/";
  const navRef = useRef<HTMLDivElement>(null);

  const [netOpen, setNetOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [draftContract, setDraftContract] = useState(daoContract);

  useEffect(() => {
    setNetOpen(false);
    setMobileMenuOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) {
        setNetOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const net = NETWORKS[chainId];

  return (
    <div
      ref={navRef}
      className="flex min-h-screen flex-col bg-white text-[#111113] dark:bg-[#0E0F12] dark:text-[#F4F4F5]"
    >
      {/* Unified Single-Row Fortitude Header */}
      <header className="sticky top-0 z-40 border-b border-[#E5E5E0] bg-white/95 backdrop-blur dark:border-[#262932] dark:bg-[#0E0F12]/95">
        <div className="fs-container flex h-[64px] items-center justify-between gap-4">
          <div className="flex items-center gap-7">
            <Link to="/" className="flex items-center gap-2.5">
              <img
                src="/logo.png"
                alt="Fortitude"
                width={28}
                height={28}
                className="h-7 w-7 shrink-0 rounded-full"
              />
              <span className="whitespace-nowrap text-[17px] font-bold tracking-[-0.025em] text-[#111113] dark:text-white">
                Fortitude Grants
              </span>
            </Link>

            <nav className="hidden items-center gap-5 lg:flex" aria-label="Primary">
              {NAV_ITEMS.map(({ to, label, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `relative whitespace-nowrap text-[14px] transition-colors ${
                      isActive
                        ? "font-semibold text-[#111113] dark:text-white"
                        : "font-medium text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
                    }`
                  }
                >
                  {label}
                  {to === "/sponsored" && net.live && (
                    <span
                      className="pointer-events-none absolute left-0 top-full mt-0.5 whitespace-nowrap font-mono text-[9.5px] font-medium leading-none text-[#71717A] dark:text-[#8B949E]"
                      title="Total FORT settled in Layer 1 FIP-103 sponsored transaction fees"
                    >
                      {formatFortMetric(sponsoredSettledWei)}
                    </span>
                  )}
                </NavLink>
              ))}
              <a
                href={BUG_BOUNTY_PORTAL_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="whitespace-nowrap text-[14px] font-medium text-[#52525B] transition-colors hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Bug Bounty
              </a>
              <a
                href={net.explorerUrl}
                className="whitespace-nowrap text-[14px] font-medium text-[#52525B] transition-colors hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
              >
                Explorer
              </a>
            </nav>
          </div>

          <div className="flex items-center gap-2">
            {/* Network Switcher */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNetOpen((v) => !v)}
                className="inline-flex h-[34px] items-center gap-1.5 rounded-lg border border-[#D4D4CE] bg-white px-2.5 text-[12.5px] font-medium text-[#111113] transition-colors hover:bg-[#F7F7F5] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#F4F4F5] dark:hover:bg-[#1E2129]"
              >
                <span className="hidden sm:inline">
                  {net.chainId === 4314 ? "Maranaia" : "Mainnet"}
                </span>
                <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                  {net.chainId}
                </span>
                {net.live && (
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      wsStatus === "live"
                        ? "bg-[#157347] dark:bg-[#34D399]"
                        : wsStatus === "reconnecting" || wsStatus === "connecting"
                          ? "bg-[#D97706] dark:bg-[#FBBF24]"
                          : "bg-[#A1A1AA]"
                    }`}
                    title={
                      wsStatus === "live"
                        ? "Live WebSocket stream connected"
                        : wsStatus === "reconnecting"
                          ? "Reconnecting WebSocket stream..."
                          : "Connecting..."
                    }
                  />
                )}
                <ChevronDown className="h-3.5 w-3.5 text-[#71717A]" />
              </button>

              {netOpen && (
                <div className="absolute right-0 top-full z-50 mt-1.5 w-60 rounded-lg border border-[#E5E5E0] bg-white p-1 shadow-sm dark:border-[#262932] dark:bg-[#15171C]">
                  {([4314, 4134] as NetworkId[]).map((id) => {
                    const n = NETWORKS[id];
                    const active = id === chainId;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => {
                          onChangeChain(id);
                          setNetOpen(false);
                        }}
                        className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-[12.5px] transition-colors ${
                          active
                            ? "bg-[#F7F7F5] font-semibold text-[#111113] dark:bg-[#1F232C] dark:text-white"
                            : "text-[#52525B] hover:bg-[#FAFAF8] dark:text-[#A1A1AA] dark:hover:bg-[#1C1F27]"
                        }`}
                      >
                        <div>
                          <div>{n.name}</div>
                          <div className="font-mono text-[11px] font-normal text-[#71717A]">
                            Chain {n.chainId}
                          </div>
                        </div>
                        <span className="text-[11px] font-medium text-[#71717A]">
                          {n.live ? "Live" : "Coming Soon"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                setDraftContract(daoContract);
                setShowSettings(true);
              }}
              aria-label="DAO Contract Settings"
              title="Configure FortitudeGrantsDAO contract address"
              className="flex h-[34px] w-[34px] items-center justify-center rounded-lg border border-[#D4D4CE] bg-white text-[#52525B] transition-colors hover:bg-[#F7F7F5] hover:text-[#111113] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129] dark:hover:text-white"
            >
              <Settings className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={onToggleDark}
              aria-label="Toggle color theme"
              title={dark ? "Switch to light mode" : "Switch to dark mode"}
              className="flex h-[34px] w-[34px] items-center justify-center rounded-lg border border-[#D4D4CE] bg-white text-[#52525B] transition-colors hover:bg-[#F7F7F5] hover:text-[#111113] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#A1A1AA] dark:hover:bg-[#1E2129] dark:hover:text-white"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              data-pii="true"
              className="ph-no-capture inline-flex h-[34px] items-center gap-2 rounded-lg bg-[#111113] px-3 text-[12.5px] font-semibold text-white transition-colors hover:bg-[#27272A] dark:bg-[#F4F4F5] dark:text-[#111113] dark:hover:bg-[#E4E4E7]"
            >
              {walletSession
                ? myParticipant?.handle || shortHex(walletSession.fortAddress, 8, 4)
                : connecting
                  ? "Connecting..."
                  : "Honeypot"}
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              className="rounded-lg border border-[#D4D4CE] p-1.5 text-[#111113] lg:hidden dark:border-[#2E323D] dark:text-[#E4E4E7]"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-[#E5E5E0] bg-white px-4 py-3 lg:hidden dark:border-[#262932] dark:bg-[#0E0F12]">
            <div className="grid grid-cols-2 gap-1.5 text-[13px]">
              {NAV_ITEMS.map((item) => (
                <Link
                  key={item.to}
                  to={item.to}
                  className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium text-[#111113] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#E4E4E7] dark:hover:bg-[#191C22]"
                >
                  {item.label}
                </Link>
              ))}
              <a
                href={BUG_BOUNTY_PORTAL_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium text-[#111113] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#E4E4E7] dark:hover:bg-[#191C22]"
              >
                Bug Bounty
              </a>
              <a
                href={net.explorerUrl}
                className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium text-[#111113] hover:bg-[#F7F7F5] dark:border-[#262932] dark:text-[#E4E4E7] dark:hover:bg-[#191C22]"
              >
                Explorer
              </a>
            </div>
          </div>
        )}
      </header>

      {/* Pending Honeypot E2E Pairing Strip */}
      {(pendingWalletLink || walletError) && (
        <div className="border-b border-[#E5E5E0] bg-[#F7F7F5] py-2 dark:border-[#262932] dark:bg-[#15171C]">
          <div className="fs-container flex flex-wrap items-center justify-between gap-3 text-[12.5px]">
            {walletError ? (
              <span className="font-medium text-[#991B1B] dark:text-[#FCA5A5]">{walletError}</span>
            ) : pendingWalletLink ? (
              <>
                <span className="text-[#111113] dark:text-[#E4E4E7]">
                  <strong>Honeypot E2E handshake pending:</strong> Approve the session inside your
                  Honeypot Wallet tab.
                </span>
                <a
                  href={pendingWalletLink.url}
                  target="honeypot-wallet-tab"
                  rel="noopener noreferrer"
                  className="fs-btn-primary py-1 text-[11.5px]"
                >
                  Open Honeypot Tab <ExternalLink className="h-3 w-3" />
                </a>
              </>
            ) : null}
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className={isHome && net.live ? "flex-1" : "fs-container flex-1 py-6"}>
        {!net.live ? (
          <section className="mx-auto my-8 max-w-2xl">
            <div className="fs-card px-8 py-12 text-center sm:px-12">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#E5E5E0] bg-[#F7F7F5] px-3 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#52525B] dark:border-[#2E323D] dark:bg-[#1B1E26] dark:text-[#A1A1AA]">
                Chain 4134 &middot; Fortitude Mainnet
              </div>
              <h1 className="mt-4 text-[26px] font-bold tracking-[-0.03em] text-[#111113] sm:text-[32px] dark:text-white">
                Coming Soon
              </h1>
              <p className="mt-3 text-[15px] font-semibold text-[#111113] dark:text-[#F4F4F5]">
                Expected March &ndash; April 2027
              </p>
              <p className="mx-auto mt-2.5 max-w-lg text-[14px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                The Fortitude Mainnet Grants DAO (27.9M FORT 20-year ecosystem treasury under
                FIP-116 / FIP-120, plus 2.1M FORT Bug Bounty at{" "}
                <a
                  href={BUG_BOUNTY_PORTAL_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-medium text-[#111113] underline underline-offset-4 hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                >
                  bounty.fortitude.grexie.com
                </a>
                ) will open at Mainnet Genesis. Email{" "}
                <a
                  href="mailto:hello@grexie.com"
                  data-pii="true"
                  className="ph-no-capture font-medium text-[#111113] underline underline-offset-4 hover:text-[#4E2A9E] dark:text-white dark:hover:text-[#C4B5FD]"
                >
                  hello@grexie.com
                </a>{" "}
                for more information.
              </p>
              <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => onChangeChain(4314)}
                  className="fs-btn-primary h-[38px] px-4 text-[13px]"
                >
                  Switch to Maranaia Testnet (Chain 4314)
                </button>
                <a
                  href="https://fortitude.grexie.com/specs/FIP-116.md"
                  className="fs-btn-secondary h-[38px] px-4 text-[13px]"
                >
                  Read FIP-116 Spec
                </a>
              </div>
            </div>
          </section>
        ) : (
          children
        )}
      </main>

      {/* Unified Fortitude Ecosystem Footer */}
      <footer className="mt-16 border-t border-[#E5E5E0] bg-[#F7F7F5] dark:border-[#262932] dark:bg-[#111317]">
        <div className="fs-container py-10">
          <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
            <div>
              <div className="flex items-center gap-2">
                <img
                  src="/logo.png"
                  alt="Fortitude"
                  width={24}
                  height={24}
                  className="h-6 w-6 shrink-0 rounded-full"
                />
                <span className="text-[15.5px] font-bold tracking-tight text-[#111113] dark:text-white">
                  Fortitude Grants
                </span>
              </div>
              <p className="mt-2.5 text-[13px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Non-custodial governance portal for the on-chain 27.9M FORT 20-year ecosystem grants
                treasury (FIP-116 / FIP-120).
              </p>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Governance
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><Link to="/" className="hover:text-[#111113] dark:hover:text-white">Treasury and Policy</Link></li>
                <li><Link to="/proposals" className="hover:text-[#111113] dark:hover:text-white">Proposals and Voting</Link></li>
                <li><Link to="/apply" className="hover:text-[#111113] dark:hover:text-white">Submit Proposal</Link></li>
                <li><Link to="/sponsored" className="hover:text-[#111113] dark:hover:text-white">Sponsored Tx Registry</Link></li>
                <li><Link to="/reputation" className="hover:text-[#111113] dark:hover:text-white">Reputation</Link></li>
              </ul>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Fortitude Network
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><a href="https://fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Fortitude Protocol</a></li>
                <li><a href="https://fortitude.grexie.com/specs/" className="hover:text-[#111113] dark:hover:text-white">Standards and Docs</a></li>
                <li><a href={net.explorerUrl} className="hover:text-[#111113] dark:hover:text-white">Fortscan Explorer</a></li>
                <li><a href={BUG_BOUNTY_PORTAL_URL} target="_blank" rel="noopener noreferrer" className="hover:text-[#111113] dark:hover:text-white">Security Bounties</a></li>
                <li><a href="https://vesting.fortitude.grexie.com" className="hover:text-[#111113] dark:hover:text-white">Treasury Vesting</a></li>
                <li><a href={HONEYPOT_ORIGIN} className="hover:text-[#111113] dark:hover:text-white">Honeypot Wallet</a></li>
              </ul>
            </div>

            <div>
              <div className="text-[11.5px] font-semibold uppercase tracking-wider text-[#71717A]">
                Source &amp; Agents
              </div>
              <ul className="mt-3 space-y-2 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><a href="/skill/SKILL.md" className="hover:text-[#111113] dark:hover:text-white">Grants Agent Skill (SKILL.md)</a></li>
                <li><a href="https://fortitude.grexie.com/skill/SKILL.md" className="hover:text-[#111113] dark:hover:text-white">Fortitude Ecosystem Skill</a></li>
                <li><a href="https://github.com/grexie/fortitude" target="_blank" rel="noreferrer" className="hover:text-[#111113] dark:hover:text-white">Fortitude GitHub</a></li>
                <li><a href="https://fortitude.grexie.com/specs/FIP-101.md" className="hover:text-[#111113] dark:hover:text-white">FIP-101 Specification</a></li>
                <li><a href="https://solid.grexie.com" target="_blank" rel="noopener noreferrer" className="hover:text-[#111113] dark:hover:text-white">Solid Hosted</a></li>
                <li><a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer" className="hover:text-[#111113] dark:hover:text-white">Support</a></li>
              </ul>
            </div>
          </div>

          <div className="mt-8 flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-5 text-[12.5px] text-[#71717A] dark:border-[#262932]">
            <span>Fortitude Grants (FIP-100, FIP-101, FIP-103, FIP-116, FIP-119, FIP-120)</span>
            <span className="font-mono text-[11.5px]">
              {net.name} (Chain {chainId}, Protocol V{snapshot.protocolVersion})
            </span>
          </div>
        </div>
      </footer>

      {/* Origin-Isolated Honeypot Wallet Modal */}
      {walletModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          onClick={() => setWalletModalOpen(false)}
        >
          <div
            className="fs-card w-full max-w-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#111113] dark:text-white" />
                <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                  Honeypot Isolated Wallet Bridge
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setWalletModalOpen(false)}
                className="rounded p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-4 text-[12.5px]">
              <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
                <div className="font-semibold">Zero Key Exposure and Shielded Payouts</div>
                <p className="mt-1 leading-relaxed">
                  Your ML-KEM-1024 viewing key and spend key stay strictly inside{" "}
                  <strong>honeypot.grexie.com</strong> over an X25519 + AES-256-GCM encrypted
                  channel. Reputation votes, grant applications, and shielded vested claims are
                  signed directly inside Honeypot.
                </p>
              </div>

              {walletError && (
                <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2C1216] dark:text-[#FCA5A5]">
                  {walletError}
                </div>
              )}

              <div
                data-pii="true"
                className="ph-no-capture rounded-lg border border-[#E5E5E0] p-3.5 dark:border-[#262932]"
              >
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#111113] dark:text-white">
                      Honeypot E2E Governance Session
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[#71717A] dark:text-[#9CA3AF]">
                      {walletSession
                        ? `${myParticipant?.handle || shortHex(walletSession.fortAddress, 14, 8)} (Safety Code ${walletSession.safetyCode})`
                        : "Connect to register a profile, propose grants, vote, and claim shielded FORT"}
                    </div>
                  </div>
                  {walletSession ? (
                    <span className="fs-pill-shielded">Connected</span>
                  ) : (
                    <span className="fs-pill-muted">Disconnected</span>
                  )}
                </div>

                {walletSession && (
                  <div className="mt-3 grid grid-cols-2 gap-2 rounded-lg border border-[#E5E5E0] bg-[#F7F7F5] p-2.5 font-mono text-[11.5px] dark:border-[#262932] dark:bg-[#0E0F12]">
                    <div>
                      <span className="fs-label block font-sans">Voting Power</span>
                      <span className="font-semibold text-[#111113] dark:text-white">
                        {myParticipant ? myParticipant.votingPower.toLocaleString() : "0"}
                      </span>
                    </div>
                    <div>
                      <span className="fs-label block font-sans">Standing (R_val)</span>
                      <span className="font-semibold text-[#111113] dark:text-white">
                        {myParticipant ? `${(myParticipant.validatorBps / 100).toFixed(1)}%` : "Unregistered"}
                      </span>
                    </div>
                  </div>
                )}

                <div className="mt-3 flex flex-wrap items-center gap-2">
                  {walletSession ? (
                    <>
                      <Link
                        to="/reputation"
                        onClick={() => setWalletModalOpen(false)}
                        className="fs-btn-secondary"
                      >
                        Manage Profile
                      </Link>
                      <button
                        type="button"
                        onClick={() => {
                          onDisconnectWallet();
                          setWalletModalOpen(false);
                        }}
                        className="fs-btn-secondary text-[#B91C1C] dark:text-[#F87171]"
                      >
                        <LogOut className="h-3.5 w-3.5" />
                        Disconnect
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      disabled={connecting}
                      onClick={() => onConnectWallet()}
                      className="fs-btn-primary"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      {connecting ? "Waiting for Honeypot Approval..." : "Connect Honeypot Wallet"}
                    </button>
                  )}

                  {pendingWalletLink && (
                    <a
                      href={pendingWalletLink.url}
                      target="honeypot-wallet-tab"
                      rel="noopener noreferrer"
                      className="fs-btn-secondary"
                    >
                      Open Honeypot Tab <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* DAO Contract Settings Modal */}
      {showSettings && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          onClick={() => setShowSettings(false)}
        >
          <div
            className="fs-card w-full max-w-lg overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <Settings className="h-4 w-4 text-[#111113] dark:text-white" />
                <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                  DAO Contract Configuration ({net.name})
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowSettings(false)}
                className="rounded p-1 text-[#71717A] hover:bg-[#F7F7F5] dark:hover:bg-[#1E2129]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-4">
              <p className="mb-3 text-[12.5px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Specify the on-chain <code className="font-mono">FortitudeGrantsDAO</code> contract
                address (<code className="font-mono">fort1...</code>) for {net.name}. Clear to
                restore the default genesis address.
              </p>
              <label className="fs-label mb-1.5 block">FortitudeGrantsDAO Address</label>
              <input
                value={draftContract}
                onChange={(e) => setDraftContract(e.target.value)}
                placeholder={net.defaultDaoContract || "fort1..."}
                data-pii="true"
                className="ph-no-capture fs-input mb-4 font-mono"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowSettings(false)}
                  className="fs-btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onChangeDaoContract(draftContract.trim() || net.defaultDaoContract);
                    setShowSettings(false);
                  }}
                  className="fs-btn-primary"
                >
                  Save and Reload
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
