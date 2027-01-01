import type {
  AuthMeResponse,
  ProgramConfig,
  PublishedDisclosure,
  PublicSubmissionsResponse,
  PublicTip,
  ReportSummary,
  ResearcherReportDetail,
  WellKnownBountyKeys,
} from "./types";

export function toBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      (data as { error?: string }).error ||
      `Request failed with HTTP ${res.status}`;
    const err = new Error(msg) as Error & { status?: number; payload?: unknown };
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data as T;
}

export const bountyApi = {
  getConfig: () => apiFetch<ProgramConfig>("/api/config"),
  getWellKnownKeys: () => apiFetch<WellKnownBountyKeys>("/.well-known/bounty-keys"),
  getDisclosures: () =>
    apiFetch<{ disclosures: PublishedDisclosure[]; tips: PublicTip[] }>("/api/disclosures"),
  getSubmissions: (filter: "all" | "disclosed" | "pending" = "all") =>
    apiFetch<PublicSubmissionsResponse>(`/api/submissions?filter=${encodeURIComponent(filter)}`),
  getPublicProfile: (handle: string) =>
    apiFetch<Record<string, unknown>>(`/api/profiles/${encodeURIComponent(handle)}`),

  // Auth & Passkey Ceremonies (NO PRF extension ever requested!)
  getMe: () => apiFetch<AuthMeResponse>("/api/auth/me"),
  logout: () => apiFetch<{ ok: boolean }>("/api/auth/logout", { method: "POST", body: "{}" }),
  registerStart: () =>
    apiFetch<Record<string, unknown>>("/api/auth/register/start", { method: "POST", body: "{}" }),
  registerFinish: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/register/finish", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAdminStatus: () =>
    apiFetch<{ setup_complete: boolean }>("/api/auth/admin/status"),
  registerAdminStart: () =>
    apiFetch<Record<string, unknown>>("/api/auth/admin/register/start", {
      method: "POST",
      body: "{}",
    }),
  registerAdminFinish: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/admin/register/finish", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  loginStart: (isAdmin = false) =>
    apiFetch<Record<string, unknown>>(
      isAdmin ? "/api/auth/admin/login/start" : "/api/auth/login/start",
      { method: "POST", body: "{}" }
    ),
  loginFinish: (payload: Record<string, unknown>, isAdmin = false) =>
    apiFetch<Record<string, unknown>>(
      isAdmin ? "/api/auth/admin/login/finish" : "/api/auth/login/finish",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  createActionChallenge: (purpose: string, action: string, actionDigestHex = "") =>
    apiFetch<Record<string, unknown>>("/api/auth/challenge", {
      method: "POST",
      body: JSON.stringify({ purpose, action, action_digest_hex: actionDigestHex }),
    }),
  addPasskey: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/passkeys/add", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  removePasskey: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/passkeys/remove", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  generateRecoveryCodes: (confirmAssertion: Record<string, unknown>) =>
    apiFetch<{ ok: boolean; recovery_codes: string[]; warning: string }>(
      "/api/auth/recovery-codes/generate",
      { method: "POST", body: JSON.stringify({ confirm_assertion: confirmAssertion }) }
    ),
  recoveryChallenge: (accountId: string) =>
    apiFetch<Record<string, unknown>>("/api/auth/recovery/challenge", {
      method: "POST",
      body: JSON.stringify({ account_id: accountId }),
    }),
  initiateRecovery: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/recovery/initiate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cancelRecovery: (confirmAssertion: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/auth/recovery/cancel", {
      method: "POST",
      body: JSON.stringify({ confirm_assertion: confirmAssertion }),
    }),
  completeRecovery: (accountId: string, recoveryId: string) =>
    apiFetch<Record<string, unknown>>("/api/auth/recovery/complete", {
      method: "POST",
      body: JSON.stringify({ account_id: accountId, recovery_id: recoveryId }),
    }),
  deleteAccount: (confirmAssertion: Record<string, unknown>, anonymizePriorCredits: boolean) =>
    apiFetch<Record<string, unknown>>("/api/auth/account/delete", {
      method: "POST",
      body: JSON.stringify({
        confirm_assertion: confirmAssertion,
        anonymize_prior_credits: anonymizePriorCredits,
      }),
    }),
  revokeOAuthToken: (tokenId: string) =>
    apiFetch<{ ok: boolean }>("/api/oauth/tokens/revoke", {
      method: "POST",
      body: JSON.stringify({ token_id: tokenId }),
    }),
  getOAuthClient: (clientId: string, redirectUri: string) =>
    apiFetch<{ client_id: string; client_name: string; redirect_uri: string }>(
      `/api/oauth/client?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}`
    ),
  getOAuthDeviceInfo: (userCode: string) =>
    apiFetch<{ user_code: string; client_id: string; scopes: string[]; expires_at_ms: number }>(
      `/api/oauth/device?user_code=${encodeURIComponent(userCode)}`
    ),
  approveOAuthCode: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/oauth/authorize", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveDeviceCode: (userCode: string, scopes?: string[]) =>
    apiFetch<Record<string, unknown>>("/oauth/device/approve", {
      method: "POST",
      body: JSON.stringify({ user_code: userCode, scopes }),
    }),

  // Researcher Reports & Profile
  listMyReports: () =>
    apiFetch<{ reports: ReportSummary[]; rate_limits: AuthMeResponse["rate_limits"] }>("/api/reports"),
  getReportDetail: (reportId: string) =>
    apiFetch<ResearcherReportDetail>(`/api/reports/${encodeURIComponent(reportId)}`),
  submitReport: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/reports", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getReceipt: (reportId: string) =>
    apiFetch<Record<string, unknown>>(`/api/reports/${encodeURIComponent(reportId)}/receipt`),
  replyToTriage: (reportId: string, encryptedMessage: unknown) =>
    apiFetch<Record<string, unknown>>(`/api/reports/${encodeURIComponent(reportId)}/reply`, {
      method: "POST",
      body: JSON.stringify({ encrypted_message: encryptedMessage }),
    }),
  attachFile: (reportId: string, encryptedAttachment: unknown) =>
    apiFetch<Record<string, unknown>>(`/api/reports/${encodeURIComponent(reportId)}/attachments`, {
      method: "POST",
      body: JSON.stringify({ encrypted_attachment: encryptedAttachment }),
    }),
  amendPayout: (reportId: string, payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>(`/api/reports/${encodeURIComponent(reportId)}/amend-payout`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  setAttribution: (reportId: string, optIn: boolean) =>
    apiFetch<Record<string, unknown>>(`/api/reports/${encodeURIComponent(reportId)}/attribution`, {
      method: "POST",
      body: JSON.stringify({ opt_in: optIn }),
    }),
  updateProfile: (payload: { handle?: string; bio?: string; links?: string[]; visible?: boolean }) =>
    apiFetch<Record<string, unknown>>("/api/profile", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteProfile: (anonymizePriorCredits: boolean) =>
    apiFetch<Record<string, unknown>>("/api/profile/delete", {
      method: "POST",
      body: JSON.stringify({ anonymize_prior_credits: anonymizePriorCredits }),
    }),

  // Grexie Treasury Admin Console
  getAdminOverview: () => apiFetch<Record<string, unknown>>("/api/admin/overview"),
  adminDecryptReport: (reportId: string) =>
    apiFetch<Record<string, unknown>>(`/api/admin/reports/${encodeURIComponent(reportId)}/decrypt`, {
      method: "POST",
      body: "{}",
    }),
  adminReassessReport: (reportId: string) =>
    apiFetch<Record<string, unknown>>(`/api/admin/reports/${encodeURIComponent(reportId)}/reassess`, {
      method: "POST",
      body: "{}",
    }),
  adminRecordTriage: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/admin/triage", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  adminPublish: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/admin/publish", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  adminPrepareBatch: (reportIds: string[]) =>
    apiFetch<Record<string, unknown>>("/api/admin/batches/prepare", {
      method: "POST",
      body: JSON.stringify({ report_ids: reportIds }),
    }),
  adminRequestAuthorisation: (batchId: string) =>
    apiFetch<Record<string, unknown>>("/api/admin/batches/request-authorisation", {
      method: "POST",
      body: JSON.stringify({ batch_id: batchId }),
    }),
  adminScheduleTip: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/admin/tips/schedule", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  adminPrepareTipBatch: (tipIds: string[]) =>
    apiFetch<Record<string, unknown>>("/api/admin/tips/prepare-batch", {
      method: "POST",
      body: JSON.stringify({ tip_ids: tipIds }),
    }),
  adminRecordTopUp: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/admin/pools/record-topup", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  adminFlushBlockTsa: () =>
    apiFetch<Record<string, unknown>>("/api/admin/blocktsa/flush", { method: "POST", body: "{}" }),
  adminPollBlockTsa: (batchId: string) =>
    apiFetch<Record<string, unknown>>("/api/admin/blocktsa/poll", {
      method: "POST",
      body: JSON.stringify({ batch_id: batchId }),
    }),
  adminPrepareCutover: (bountyContract4134: string) =>
    apiFetch<Record<string, unknown>>("/api/admin/cutover/prepare", {
      method: "POST",
      body: JSON.stringify({ bounty_contract_4134: bountyContract4134 }),
    }),
  adminActivateCutover: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/admin/cutover/activate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  adminRewrapDbKeys: () =>
    apiFetch<Record<string, unknown>>("/api/admin/keys/rewrap-db", { method: "POST", body: "{}" }),
};

/** Executes a browser WebAuthn passkey registration (strict UV, ZERO PRF extension!). */
export async function performPasskeyCreate(
  challengeOpts: Record<string, unknown>,
  label = "Passkey"
): Promise<Record<string, unknown>> {
  if (!navigator.credentials?.create) {
    throw new Error("WebAuthn Passkeys are not supported in this browser");
  }
  const rp = (challengeOpts.rp as { id: string; name: string }) ?? {
    id: window.location.hostname,
    name: "Fortitude Bug Bounty",
  };
  const user = (challengeOpts.user as { id: string; name: string; displayName: string }) ?? {
    id: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
    name: label.toLowerCase().replace(/[^a-z0-9_-]+/g, "-") || "passkey",
    displayName: label,
  };
  // Deliberately omit excludeCredentials so users can create distinct backup passkeys
  // (unique random user.id + unique user.name) without triggering WebAuthn InvalidStateError
  // ("The object is in an invalid state.") on platform authenticators like iCloud Keychain.
  const publicKeyOptions: PublicKeyCredentialCreationOptions = {
    challenge: fromBase64Url(String(challengeOpts.challenge)) as BufferSource,
    rp: { id: rp.id, name: rp.name },
    user: {
      id: fromBase64Url(user.id) as BufferSource,
      name: user.name,
      displayName: user.displayName,
    },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: {
      userVerification: "required",
      residentKey: "required",
      requireResidentKey: true,
    },
    attestation: "none",
    // Explicitly zero extensions: never request WebAuthn PRF on bounty accounts.
  };

  const cred = (await navigator.credentials.create({
    publicKey: publicKeyOptions,
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error("Passkey creation was cancelled");
  const resp = cred.response as AuthenticatorAttestationResponse;
  return {
    challenge_id: challengeOpts.challenge_id,
    credential_id: toBase64Url(cred.rawId),
    label,
    client_data_json: toBase64Url(resp.clientDataJSON),
    attestation_object: toBase64Url(resp.attestationObject),
  };
}

/** Executes a browser WebAuthn passkey assertion (strict UV, ZERO PRF extension!). */
export async function performPasskeyGet(
  challengeOpts: Record<string, unknown>
): Promise<Record<string, unknown>> {
  if (!navigator.credentials?.get) {
    throw new Error("WebAuthn Passkeys are not supported in this browser");
  }
  const rp = challengeOpts.rp as { id: string } | undefined;
  // Explicitly omit allowCredentials so Safari/Chrome always show the discoverable passkey picker.
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: fromBase64Url(String(challengeOpts.challenge)) as BufferSource,
      rpId: rp?.id ?? window.location.hostname,
      userVerification: "required",
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error("Passkey verification was cancelled");
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    challenge_id: challengeOpts.challenge_id,
    credential_id: toBase64Url(cred.rawId),
    client_data_json: toBase64Url(resp.clientDataJSON),
    authenticator_data: toBase64Url(resp.authenticatorData),
    signature: toBase64Url(resp.signature),
  };
}
