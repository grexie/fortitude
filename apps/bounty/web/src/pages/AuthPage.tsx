import React, { useEffect, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { CheckCircle2, KeyRound } from "lucide-react";
import { bountyApi, performPasskeyCreate, performPasskeyGet } from "../api/client";
import type { AuthMeResponse } from "../api/types";
import { HoneypotConnectCard } from "../components/HoneypotConnectCard";
import { honeypotWallet } from "../wallet/honeypot";

interface AuthPageProps {
  me: AuthMeResponse | null;
  onRefreshMe: () => Promise<void>;
}

export const AuthPage: React.FC<AuthPageProps> = ({ me, onRefreshMe }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const isOAuthApprove = location.pathname === "/oauth/authorize";
  const isDeviceApprove = location.pathname === "/device";

  const [tab, setTab] = useState<"researcher" | "recovery">("researcher");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [recAccountId, setRecAccountId] = useState("");
  const [recCode, setRecCode] = useState("");
  const [recCompleteId, setRecCompleteId] = useState("");
  const [postSignInStep, setPostSignInStep] = useState(false);

  const [deviceCodeInput, setDeviceCodeInput] = useState(searchParams.get("user_code") ?? "");
  const [deviceInfo, setDeviceInfo] = useState<{
    user_code: string;
    client_id: string;
    scopes: string[];
  } | null>(null);
  const [oauthClient, setOAuthClient] = useState<{
    client_id: string;
    client_name: string;
    redirect_uri: string;
  } | null>(null);
  const [oauthClientError, setOAuthClientError] = useState<string | null>(null);

  const oauthClientId = searchParams.get("client_id") ?? "";
  const oauthRedirectUri = searchParams.get("redirect_uri") ?? "";

  useEffect(() => {
    if (!isOAuthApprove) return;
    setOAuthClient(null);
    setOAuthClientError(null);
    if (!oauthClientId || !oauthRedirectUri) {
      setOAuthClientError("Missing client_id or redirect_uri.");
      return;
    }
    void bountyApi
      .getOAuthClient(oauthClientId, oauthRedirectUri)
      .then((c) => setOAuthClient(c))
      .catch((e: unknown) => {
        setOAuthClientError(
          e instanceof Error ? e.message : "Unregistered OAuth client or redirect_uri mismatch."
        );
      });
  }, [isOAuthApprove, oauthClientId, oauthRedirectUri]);

  useEffect(() => {
    if (!isDeviceApprove || !me) {
      setDeviceInfo(null);
      return;
    }
    const clean = deviceCodeInput.trim().toUpperCase();
    if (clean.length < 8) {
      setDeviceInfo(null);
      return;
    }
    let active = true;
    void bountyApi
      .getOAuthDeviceInfo(clean)
      .then((info) => {
        if (active) setDeviceInfo(info);
      })
      .catch(() => {
        if (active) setDeviceInfo(null);
      });
    return () => {
      active = false;
    };
  }, [isDeviceApprove, me, deviceCodeInput]);

  const handleRegisterResearcher = async () => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const ch = await bountyApi.registerStart();
      const payload = await performPasskeyCreate(ch, "Primary passkey");
      await bountyApi.registerFinish(payload);
      await onRefreshMe();
      if (honeypotWallet.session?.bountyTag40) {
        navigate("/submit");
      } else {
        setPostSignInStep(true);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Passkey registration failed");
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async () => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const ch = await bountyApi.loginStart(false);
      const assertion = await performPasskeyGet(ch);
      const res = await bountyApi.loginFinish(assertion, false);
      await onRefreshMe();
      if (isOAuthApprove || isDeviceApprove) return;
      if (res.role === "grexie_treasury_admin") {
        navigate("/admin");
        return;
      }
      if (honeypotWallet.session?.bountyTag40) {
        navigate("/dashboard");
      } else {
        setPostSignInStep(true);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  };

  const handleInitiateRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const ch = await bountyApi.recoveryChallenge(recAccountId.trim());
      const reg = await performPasskeyCreate(ch, "Recovered passkey");
      const res = await bountyApi.initiateRecovery({
        account_id: recAccountId.trim(),
        recovery_code: recCode.trim(),
        new_passkey_registration: reg,
      });
      setRecCompleteId(String(res.recovery_id));
      setMsg(
        `Recovery ${String(res.recovery_id)} started. A 72-hour waiting period applies and can be cancelled by an existing passkey.`
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Recovery failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCompleteRecovery = async () => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      await bountyApi.completeRecovery(recAccountId.trim(), recCompleteId.trim());
      setTab("researcher");
      setMsg("Your recovered passkey is now active. Sign in with your new passkey to continue.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Cannot complete recovery yet");
    } finally {
      setBusy(false);
    }
  };

  const handleApproveOAuth = async () => {
    if (!oauthClient) return;
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.approveOAuthCode({
        client_id: oauthClient.client_id,
        redirect_uri: oauthClient.redirect_uri,
        code_challenge: searchParams.get("code_challenge") ?? "",
        code_challenge_method: searchParams.get("code_challenge_method") ?? "S256",
        scope: searchParams.get("scope") ?? "reports:read reports:write",
        state: searchParams.get("state") ?? "",
      });
      const redirectUri = String(res.redirect_uri);
      const sep = redirectUri.includes("?") ? "&" : "?";
      window.location.href = `${redirectUri}${sep}code=${encodeURIComponent(String(res.code))}&state=${encodeURIComponent(String(res.state ?? ""))}`;
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Authorization failed");
    } finally {
      setBusy(false);
    }
  };

  const handleApproveDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.approveDeviceCode(deviceCodeInput.trim());
      setMsg(`Device code ${String(res.user_code)} approved. You can return to your terminal.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Device approval failed");
    } finally {
      setBusy(false);
    }
  };

  if (isOAuthApprove || isDeviceApprove) {
    const isAdminSession = me?.session.role === "grexie_treasury_admin";
    return (
      <div className="fs-card ph-no-capture mx-auto max-w-lg space-y-4 p-6">
        <h1 className="text-[19px] font-bold">
          {isOAuthApprove ? "Authorize MCP client" : "Approve device code"}
        </h1>
        {isAdminSession && (
          <div className="rounded-lg border border-[#F5D08A] bg-[#FFFBEB] p-3.5 text-[12.5px] leading-relaxed text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
            <strong>Grexie Treasury Admin access warning:</strong> You are signed in as Grexie
            Treasury Admin. Approving this client grants Grexie Treasury Admin MCP access
            (including report decryption and payout preparation for granted write scopes) for 30
            days.
          </div>
        )}
        {!me ? (
          <div className="space-y-3">
            <p className="text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
              Sign in with your passkey first.
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleLogin()}
              className="fs-btn-primary"
            >
              <KeyRound className="h-4 w-4" /> Sign in with passkey
            </button>
          </div>
        ) : isOAuthApprove ? (
          oauthClientError ? (
            <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
              Authorization blocked: {oauthClientError}
            </div>
          ) : !oauthClient ? (
            <p className="text-[13px] text-[#71717A]">Verifying registered client...</p>
          ) : (
            <div className="space-y-3 text-[13px]">
              <div className="space-y-1.5 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 text-[12.5px] dark:border-[#262932] dark:bg-[#101216]">
                <div>
                  <span className="fs-label block">Client application</span>
                  <span className="font-semibold text-[#111113] dark:text-white">
                    {oauthClient.client_name}
                  </span>
                </div>
                <div>
                  <span className="fs-label block">Client ID</span>
                  <span className="font-mono text-[11.5px]">{oauthClient.client_id}</span>
                </div>
                <div>
                  <span className="fs-label block">Redirect URI</span>
                  <span className="break-all font-mono text-[11.5px] text-[#157347] dark:text-[#6EE7B7]">
                    {oauthClient.redirect_uri}
                  </span>
                </div>
                <div>
                  <span className="fs-label block">Requested scopes</span>
                  <span className="font-mono text-[11.5px]">
                    {searchParams.get("scope") || "reports:read reports:write"}
                  </span>
                </div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleApproveOAuth()}
                className="fs-btn-emerald"
              >
                Approve 30-day access
              </button>
            </div>
          )
        ) : (
          <form onSubmit={(e) => void handleApproveDevice(e)} className="ph-no-capture space-y-3">
            <label className="fs-label block">Device code</label>
            <input
              value={deviceCodeInput}
              onChange={(e) => setDeviceCodeInput(e.target.value)}
              placeholder="ABCD-1234"
              required
              className="fs-input ph-no-capture font-mono uppercase"
            />
            {deviceInfo && (
              <div className="space-y-1 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 text-[12px] dark:border-[#262932] dark:bg-[#101216]">
                <div>
                  <span className="fs-label block">Client ID</span>
                  <span className="font-mono text-[11.5px]">{deviceInfo.client_id}</span>
                </div>
                <div>
                  <span className="fs-label block">Requested scopes</span>
                  <span className="font-mono text-[11.5px]">
                    {deviceInfo.scopes.length > 0
                      ? deviceInfo.scopes.join(" ")
                      : "reports:read reports:write"}
                  </span>
                </div>
              </div>
            )}
            <button type="submit" disabled={busy} className="fs-btn-emerald">
              Approve device
            </button>
          </form>
        )}
        {msg && <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[12.5px] text-[#157347]">{msg}</div>}
        {error && <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B]">{error}</div>}
      </div>
    );
  }

  if (postSignInStep && me?.session.role === "researcher") {
    return (
      <div className="fs-card ph-no-capture mx-auto max-w-lg space-y-4 p-6">
        <div className="flex items-center gap-2 text-[#157347] dark:text-[#6EE7B7]">
          <CheckCircle2 className="h-5 w-5" />
          <h1 className="text-[18px] font-bold text-[#111113] dark:text-white">
            Step 2: Connect Honeypot wallet
          </h1>
        </div>
        <p className="text-[13px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
          Your passkey account is ready. Connect Honeypot to receive your verified Mainnet ft1...
          bounty payout tag before submitting a report.
        </p>
        <HoneypotConnectCard />
        <div className="flex flex-wrap gap-2 pt-1">
          <Link to="/submit" className="fs-btn-primary">
            Submit a report
          </Link>
          <Link to="/dashboard" className="fs-btn-secondary">
            Go to dashboard
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="ph-no-capture mx-auto max-w-lg space-y-4">
      <div className="fs-card overflow-hidden">
        <div className="flex border-b border-[#E5E5E0] text-[12.5px] font-semibold dark:border-[#262932]">
          {[
            { id: "researcher" as const, label: "Researcher" },
            { id: "recovery" as const, label: "Recovery" },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setTab(t.id);
                setError(null);
                setMsg(null);
              }}
              className={`flex-1 py-3 text-center transition-colors ${
                tab === t.id
                  ? "border-b-2 border-[#111113] text-[#111113] dark:border-white dark:text-white"
                  : "text-[#71717A] hover:text-[#111113] dark:hover:text-white"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="space-y-4 p-5">
          {tab === "researcher" && (
            <>
              <p className="text-[13px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                Sign in with a passkey (no email or password), then connect your Honeypot wallet to
                get your Mainnet ft1... payout tag.
              </p>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRegisterResearcher()}
                  className="fs-btn-primary h-[40px]"
                >
                  <KeyRound className="h-4 w-4" /> Create account
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLogin()}
                  className="fs-btn-secondary h-[40px]"
                >
                  Sign in with passkey
                </button>
              </div>
            </>
          )}

          {tab === "recovery" && (
            <form onSubmit={(e) => void handleInitiateRecovery(e)} className="space-y-3">
              <p className="text-[12.5px] text-[#52525B] dark:text-[#9CA3AF]">
                Recover access with an unused recovery code. A 72-hour waiting period applies before
                the new passkey activates.
              </p>
              <input
                value={recAccountId}
                onChange={(e) => setRecAccountId(e.target.value)}
                placeholder="Account ID (res_...)"
                required
                className="fs-input ph-no-capture font-mono"
              />
              <input
                value={recCode}
                onChange={(e) => setRecCode(e.target.value)}
                placeholder="Recovery code (xxxx-xxxx-xxxx-xxxx)"
                required
                className="fs-input ph-no-capture font-mono"
              />
              <button type="submit" disabled={busy} className="fs-btn-primary w-full">
                Start 72-hour recovery
              </button>

              <div className="border-t border-[#E5E5E0] pt-3 dark:border-[#262932]">
                <div className="fs-label mb-1.5">Activate after 72 hours</div>
                <div className="flex gap-2">
                  <input
                    value={recCompleteId}
                    onChange={(e) => setRecCompleteId(e.target.value)}
                    placeholder="Recovery ID (rec_...)"
                    className="fs-input ph-no-capture font-mono"
                  />
                  <button
                    type="button"
                    disabled={busy || !recCompleteId.trim()}
                    onClick={() => void handleCompleteRecovery()}
                    className="fs-btn-secondary whitespace-nowrap"
                  >
                    Activate
                  </button>
                </div>
              </div>
            </form>
          )}

          {msg && (
            <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[12.5px] text-[#157347]">
              {msg}
            </div>
          )}
          {error && (
            <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B]">
              {error}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
