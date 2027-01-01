import React, { useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { LogOut, Menu, Moon, Sun, X } from "lucide-react";
import type { AuthMeResponse, ProgramConfig } from "../api/types";

interface LayoutProps {
  config: ProgramConfig | null;
  me: AuthMeResponse | null;
  dark: boolean;
  onToggleDark: () => void;
  onLogout: () => void;
  children: React.ReactNode;
}

export const Layout: React.FC<LayoutProps> = ({
  me,
  dark,
  onToggleDark,
  onLogout,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();

  const isAdmin = me?.session.role === "grexie_treasury_admin";

  const navItems = [
    { to: "/submit", label: "Submit", end: false, hardReload: false },
    { to: "/disclosures", label: "Disclosures", end: false, hardReload: false },
    { to: "/dashboard", label: "Dashboard", end: false, hardReload: true },
    ...(isAdmin ? [{ to: "/admin", label: "Admin", end: false, hardReload: true }] : []),
  ];

  return (
    <div className="flex min-h-screen flex-col overflow-x-hidden bg-[#F8F9FA] text-[#111113] dark:bg-[#0C0D10] dark:text-[#F4F4F5]">
      <header className="sticky top-0 z-40 border-b border-[#E5E5E0] bg-white/95 backdrop-blur dark:border-[#262932] dark:bg-[#0E0F12]/95">
        <div className="fs-container flex h-[60px] items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-6">
            <Link to="/" className="flex shrink-0 items-center gap-2.5">
              <img
                src="/logo.png"
                alt="Fortitude"
                width={26}
                height={26}
                className="h-6.5 w-6.5 shrink-0 rounded-full"
              />
              <span className="whitespace-nowrap text-[15.5px] font-bold tracking-[-0.02em] text-[#111113] dark:text-white">
                Fortitude Bounty
              </span>
            </Link>

            <nav className="hidden items-center gap-5 lg:flex" aria-label="Primary">
              {navItems.map((item) =>
                item.hardReload ? (
                  <a
                    key={item.to}
                    href={item.to}
                    className={`whitespace-nowrap text-[13.5px] transition-colors ${
                      location.pathname === item.to ||
                      location.pathname.startsWith(`${item.to}/`)
                        ? "font-semibold text-[#111113] dark:text-white"
                        : "font-medium text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
                    }`}
                  >
                    {item.label}
                  </a>
                ) : (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      `whitespace-nowrap text-[13.5px] transition-colors ${
                        isActive
                          ? "font-semibold text-[#111113] dark:text-white"
                          : "font-medium text-[#52525B] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:text-white"
                      }`
                    }
                  >
                    {item.label}
                  </NavLink>
                )
              )}
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={onToggleDark}
              aria-label="Toggle color theme"
              className="flex h-[34px] w-[34px] shrink-0 items-center justify-center rounded-lg border border-[#D4D4CE] bg-white text-[#52525B] hover:bg-[#F7F7F5] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#A1A1AA]"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            {me ? (
              <div className="flex items-center gap-1.5">
                <a
                  href={isAdmin ? "/admin" : "/dashboard"}
                  className="fs-btn-secondary h-[34px] px-2.5 text-[12px]"
                >
                  <span className="max-w-[110px] truncate">
                    {isAdmin
                      ? "Treasury"
                      : me.profile?.handle
                        ? `@${me.profile.handle}`
                        : "Account"}
                  </span>
                </a>
                <button
                  type="button"
                  onClick={onLogout}
                  title="Sign out"
                  aria-label="Sign out"
                  className="flex h-[34px] w-[34px] shrink-0 items-center justify-center rounded-lg border border-[#D4D4CE] bg-white text-[#52525B] hover:bg-[#FEF2F2] hover:text-[#991B1B] dark:border-[#2E323D] dark:bg-[#15171C] dark:text-[#A1A1AA]"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <a href="/auth" className="fs-btn-primary h-[34px] whitespace-nowrap px-3 text-[12.5px]">
                Sign in
              </a>
            )}

            <button
              type="button"
              onClick={() => setMobileOpen((v) => !v)}
              aria-label="Toggle menu"
              className="flex h-[34px] w-[34px] shrink-0 items-center justify-center rounded-lg border border-[#D4D4CE] lg:hidden dark:border-[#2E323D]"
            >
              {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="border-t border-[#E5E5E0] bg-white px-4 py-3 lg:hidden dark:border-[#262932] dark:bg-[#0E0F12]">
            <div className="grid grid-cols-2 gap-1.5 text-[13px]">
              {navItems.map((item) =>
                item.hardReload ? (
                  <a
                    key={item.to}
                    href={item.to}
                    onClick={() => setMobileOpen(false)}
                    className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium dark:border-[#262932]"
                  >
                    {item.label}
                  </a>
                ) : (
                  <Link
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className="rounded-lg border border-[#E5E5E0] px-3 py-2 font-medium dark:border-[#262932]"
                  >
                    {item.label}
                  </Link>
                )
              )}
            </div>
          </div>
        )}
      </header>

      <main className="fs-container flex-1 py-6">{children}</main>

      <footer className="mt-14 border-t border-[#E5E5E0] bg-[#F7F7F5] dark:border-[#262932] dark:bg-[#111317]">
        <div className="fs-container py-8">
          <div className="grid grid-cols-1 gap-6 sm:grid-cols-2 md:grid-cols-4">
            <div>
              <div className="flex items-center gap-2">
                <img src="/logo.png" alt="Fortitude" width={20} height={20} className="h-5 w-5 rounded-full" />
                <span className="text-[14px] font-bold tracking-tight text-[#111113] dark:text-white">
                  Fortitude Bounty
                </span>
              </div>
              <p className="mt-2 text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Encrypted vulnerability reporting for Fortitude and Honeypot. No email or KYC required.
              </p>
            </div>
            <div>
              <div className="fs-label">Program</div>
              <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><Link to="/" className="hover:underline">Rewards and scope</Link></li>
                <li><Link to="/submit" className="hover:underline">Submit a report</Link></li>
                <li><Link to="/disclosures" className="hover:underline">Disclosures</Link></li>
                <li><a href="/auth" className="hover:underline">Sign in and recovery</a></li>
              </ul>
            </div>
            <div>
              <div className="fs-label">Verification</div>
              <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><a href="/.well-known/bounty-keys" className="hover:underline">Public encryption keys</a></li>
                <li><a href="/skill/SKILL.md" className="hover:underline">Researcher MCP guide</a></li>
                <li><a href="https://blocktsa.com" target="_blank" rel="noopener noreferrer" className="hover:underline">BlockTSA</a></li>
              </ul>
            </div>
            <div>
              <div className="fs-label">Ecosystem</div>
              <ul className="mt-2.5 space-y-1.5 text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                <li><a href="https://fortitude.grexie.com" target="_blank" rel="noopener noreferrer" className="hover:underline">Fortitude</a></li>
                <li><a href="https://honeypot.grexie.com" target="_blank" rel="noopener noreferrer" className="hover:underline">Honeypot Wallet</a></li>
                <li>
                  <a
                    href="https://hello.grexie.com"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:underline"
                  >
                    Support
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-4 text-[12px] text-[#71717A] dark:border-[#262932]">
            <span>Fortitude Bug Bounty (v0.9.5)</span>
            <span className="font-mono text-[11.5px]">bounty.fortitude.grexie.com</span>
          </div>
        </div>
      </footer>
    </div>
  );
};
