import React, { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Route, Routes, useLocation } from "react-router-dom";
import { bountyApi } from "./api/client";
import type { AuthMeResponse, ProgramConfig } from "./api/types";
import { Layout } from "./components/Layout";
import { AdminPage } from "./pages/AdminPage";
import { AuthPage } from "./pages/AuthPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DisclosuresPage } from "./pages/DisclosuresPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProfilePage } from "./pages/ProfilePage";
import { SubmitPage } from "./pages/SubmitPage";

const SENSITIVE_CSP_PREFIXES = ["/auth", "/oauth", "/device", "/dashboard", "/admin"];

function isSensitiveCspPath(pathname: string): boolean {
  const clean = pathname.replace(/\/+$/, "") || "/";
  return SENSITIVE_CSP_PREFIXES.some((p) => clean === p || clean.startsWith(`${p}/`));
}

const INITIAL_LOAD_WAS_SENSITIVE =
  typeof window !== "undefined" ? isSensitiveCspPath(window.location.pathname) : false;

/**
 * Hardened defense-in-depth boundary guard (`[NEW-H1]`):
 * Snapshots whether the initial document load was a `STRICT_CSP` route. If SPA navigation
 * enters any `STRICT_CSP` route (`/auth`, `/oauth/*`, `/device`, `/dashboard`, `/admin`) from
 * a non-sensitive initial load (`!INITIAL_LOAD_WAS_SENSITIVE`) OR whenever any `hello.grexie.com`
 * script is present in DOM, immediately forces `window.location.replace(window.location.href)`
 * and returns `null` BEFORE mounting AuthPage / DashboardPage / AdminPage.
 */
const SensitiveRouteCspGuard: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const inSensitive = isSensitiveCspPath(location.pathname);
  const hasSupportScript =
    typeof document !== "undefined" &&
    document.querySelector('script[src*="hello.grexie.com"]') !== null;
  const needsHardReload = inSensitive && (!INITIAL_LOAD_WAS_SENSITIVE || hasSupportScript);

  useEffect(() => {
    if (needsHardReload) {
      window.location.replace(window.location.href);
    }
  }, [needsHardReload, location.pathname, location.search]);

  if (needsHardReload) {
    return null;
  }
  return <>{children}</>;
};

export const App: React.FC = () => {
  const [config, setConfig] = useState<ProgramConfig | null>(null);
  const [me, setMe] = useState<AuthMeResponse | null>(null);
  const [dark, setDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("fortitude_bounty:theme");
      if (saved) return saved === "dark";
    } catch {}
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("fortitude_bounty:theme", dark ? "dark" : "light");
    } catch {}
  }, [dark]);

  const refreshMe = useCallback(async () => {
    try {
      const data = await bountyApi.getMe();
      setMe(data);
    } catch {
      setMe(null);
    }
  }, []);

  useEffect(() => {
    void bountyApi.getConfig().then(setConfig).catch(() => {});
    void refreshMe();
  }, [refreshMe]);

  const handleLogout = async () => {
    try {
      await bountyApi.logout();
    } catch {}
    setMe(null);
  };

  return (
    <BrowserRouter>
      <SensitiveRouteCspGuard>
        <Layout
          config={config}
          me={me}
          dark={dark}
          onToggleDark={() => setDark((d) => !d)}
          onLogout={() => void handleLogout()}
        >
          <Routes>
            <Route path="/" element={<OverviewPage config={config} />} />
            <Route path="/submit" element={<SubmitPage config={config} me={me} />} />
            <Route path="/dashboard" element={<DashboardPage me={me} onRefreshMe={refreshMe} />} />
            <Route path="/disclosures" element={<DisclosuresPage />} />
            <Route path="/r/:handle" element={<ProfilePage />} />
            <Route path="/auth" element={<AuthPage me={me} onRefreshMe={refreshMe} />} />
            <Route path="/oauth/authorize" element={<AuthPage me={me} onRefreshMe={refreshMe} />} />
            <Route path="/device" element={<AuthPage me={me} onRefreshMe={refreshMe} />} />
            <Route path="/admin" element={<AdminPage me={me} onRefreshMe={refreshMe} />} />
          </Routes>
        </Layout>
      </SensitiveRouteCspGuard>
    </BrowserRouter>
  );
};
