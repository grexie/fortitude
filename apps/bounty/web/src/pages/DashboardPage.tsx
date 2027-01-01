import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Download,
  KeyRound,
  Lock,
  MessageSquare,
  Paperclip,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCheck,
} from "lucide-react";
import { bountyApi, performPasskeyCreate, performPasskeyGet } from "../api/client";
import type {
  AuthMeResponse,
  ReportSummary,
  ResearcherReportDetail,
  WellKnownBountyKeys,
} from "../api/types";
import { HoneypotConnectCard } from "../components/HoneypotConnectCard";
import {
  bytesToHex,
  computeTag40PayeeCommitment,
  encryptPqV1,
  randomBytes,
  signPayoutAmendment,
  verifyWellKnownBountyKeys,
} from "../crypto/pqBounty";
import { honeypotWallet } from "../wallet/honeypot";

interface DashboardPageProps {
  me: AuthMeResponse | null;
  onRefreshMe: () => Promise<void>;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({ me, onRefreshMe }) => {
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [keysDoc, setKeysDoc] = useState<WellKnownBountyKeys | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [activeReportId, setActiveReportId] = useState<string | null>(null);
  const [reportDetails, setReportDetails] = useState<Record<string, ResearcherReportDetail>>({});
  const [loadingDetailId, setLoadingDetailId] = useState<string | null>(null);
  const [replyText, setReplyText] = useState("");
  const [amendTag40, setAmendTag40] = useState(() => honeypotWallet.session?.bountyTag40 ?? "");
  const [amendSeed, setAmendSeed] = useState("");

  const [handle, setHandle] = useState(me?.profile?.handle ?? "");
  const [bio, setBio] = useState(me?.profile?.bio ?? "");
  const [linksText, setLinksText] = useState((me?.profile?.links ?? []).join("\n"));
  const [visible, setVisible] = useState(me?.profile?.visible ?? true);

  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [newKeyLabel, setNewKeyLabel] = useState("Backup passkey");
  const [pendingBackupPasskey, setPendingBackupPasskey] = useState<{
    confirmAssertion: Record<string, unknown>;
    regCh: Record<string, unknown>;
    label: string;
  } | null>(null);

  useEffect(() => {
    setHandle(me?.profile?.handle ?? "");
    setBio(me?.profile?.bio ?? "");
    setLinksText((me?.profile?.links ?? []).join("\n"));
    setVisible(me?.profile?.visible ?? true);
  }, [me?.profile]);

  const loadReports = async () => {
    if (!me || me.session.role !== "researcher") return;
    try {
      const res = await bountyApi.listMyReports();
      setReports(res.reports);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load reports");
    }
  };

  const fetchReportDetail = async (reportId: string) => {
    setLoadingDetailId(reportId);
    try {
      const detail = await bountyApi.getReportDetail(reportId);
      setReportDetails((prev) => ({ ...prev, [reportId]: detail }));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load report details");
    } finally {
      setLoadingDetailId((cur) => (cur === reportId ? null : cur));
    }
  };

  const handleToggleReportDetail = (reportId: string) => {
    if (activeReportId === reportId) {
      setActiveReportId(null);
      return;
    }
    setActiveReportId(reportId);
    void fetchReportDetail(reportId);
  };

  useEffect(() => {
    void loadReports();
    void bountyApi.getWellKnownKeys().then((d) => {
      if (verifyWellKnownBountyKeys(d).valid) setKeysDoc(d);
    });
  }, [me?.session.account_id]);

  if (!me || me.session.role !== "researcher") {
    return (
      <div className="fs-card mx-auto max-w-lg p-6 text-center">
        <KeyRound className="mx-auto h-7 w-7 text-[#4E2A9E]" />
        <h1 className="mt-3 text-[18px] font-bold">Researcher dashboard</h1>
        <p className="mt-1.5 text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
          Sign in with your passkey to view your reports, receipts, and recovery codes.
        </p>
        <Link to="/auth" className="fs-btn-primary mt-4">
          Sign in
        </Link>
      </div>
    );
  }

  const rl = me.rate_limits;

  const handleDownloadReceipt = async (reportId: string) => {
    setError(null);
    try {
      const r = await bountyApi.getReceipt(reportId);
      const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `bounty-receipt-${reportId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setStatusMsg(`Downloaded signed receipt for ${reportId}.`);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to fetch receipt");
    }
  };

  const handleSendReply = async (reportId: string) => {
    setError(null);
    if (!keysDoc || !replyText.trim()) return;
    try {
      const env = await encryptPqV1(
        keysDoc.keys_document.triage_encryption.active,
        new TextEncoder().encode(replyText.trim())
      );
      await bountyApi.replyToTriage(reportId, env);
      setReplyText("");
      setStatusMsg(`Encrypted reply sent on ${reportId}.`);
      await loadReports();
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to send reply");
    }
  };

  const handleAttachFile = async (reportId: string, file: File) => {
    setError(null);
    if (!keysDoc) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const wrapped = new TextEncoder().encode(
        JSON.stringify({ filename: file.name, mime: file.type, bytes_hex: bytesToHex(bytes) })
      );
      const env = await encryptPqV1(keysDoc.keys_document.triage_encryption.active, wrapped);
      await bountyApi.attachFile(reportId, env);
      setStatusMsg(`Encrypted attachment "${file.name}" uploaded to ${reportId}.`);
      await loadReports();
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to attach file");
    }
  };

  const handleAmendPayout = async (report: ReportSummary) => {
    setError(null);
    try {
      const salt = randomBytes(32);
      const { commitment, canonicalTag40 } = computeTag40PayeeCommitment(amendTag40, salt);
      const newPayeeCommHex = bytesToHex(commitment);
      const nonce = report.amendment_count + 1;
      const { publicKeyHex, signatureHex } = signPayoutAmendment({
        amendmentSeedHex: amendSeed.trim(),
        reportId: report.report_id,
        reportCommitmentHex: report.report_commitment,
        newPayeeCommitmentHex: newPayeeCommHex,
        amendmentNonce: nonce,
      });
      await bountyApi.amendPayout(report.report_id, {
        new_payout_tag40: canonicalTag40,
        new_payee_salt: bytesToHex(salt),
        new_payee_commitment: newPayeeCommHex,
        amendment_nonce: nonce,
        amendment_mldsa65_pubkey_hex: publicKeyHex,
        amendment_signature_hex: signatureHex,
      });
      setAmendTag40(canonicalTag40);
      setAmendSeed("");
      setStatusMsg(
        `Payout tag updated for ${report.report_id}. Save your new payeeSalt: ${bytesToHex(salt)}`
      );
      await loadReports();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Payout update failed");
    }
  };

  const handleToggleAttribution = async (report: ReportSummary) => {
    setError(null);
    try {
      await bountyApi.setAttribution(report.report_id, !report.attribution_opt_in);
      setStatusMsg(
        `Credit for ${report.report_id} set to ${!report.attribution_opt_in ? "public handle" : "anonymous"}.`
      );
      await loadReports();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to update attribution");
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const links = linksText
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      await bountyApi.updateProfile({
        handle: handle.trim() || undefined,
        bio,
        links,
        visible,
      });
      setStatusMsg("Profile saved.");
      await onRefreshMe();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update profile");
    }
  };

  const handleAddPasskeyStep1 = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      const label = newKeyLabel.trim() || "Backup passkey";
      const confirmCh = await bountyApi.createActionChallenge("account_action", "add_passkey");
      const confirmAssertion = await performPasskeyGet(confirmCh);
      const regCh = await bountyApi.createActionChallenge("add_passkey_register", "add_passkey");
      setPendingBackupPasskey({ confirmAssertion, regCh, label });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to verify existing passkey");
    }
  };

  const handleAddPasskeyStep2 = async () => {
    if (!pendingBackupPasskey) return;
    const { confirmAssertion, regCh, label } = pendingBackupPasskey;
    setError(null);
    try {
      // Fresh click gesture with focused document so Safari/Chrome allow credentials.create().
      const regPayload = await performPasskeyCreate(regCh, label);
      await bountyApi.addPasskey({
        existing_passkey_assertion: confirmAssertion,
        new_passkey_registration: regPayload,
      });
      setPendingBackupPasskey(null);
      setStatusMsg("Backup passkey added.");
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to register backup passkey");
    }
  };

  const handleRemovePasskey = async (credId: string) => {
    setError(null);
    try {
      const confirmCh = await bountyApi.createActionChallenge("account_action", "remove_passkey");
      const confirmAssertion = await performPasskeyGet(confirmCh);
      await bountyApi.removePasskey({
        credential_id: credId,
        confirm_assertion: confirmAssertion,
      });
      setStatusMsg("Passkey removed and MCP tokens revoked.");
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to remove passkey");
    }
  };

  const handleGenerateRecoveryCodes = async () => {
    setError(null);
    try {
      const ch = await bountyApi.createActionChallenge("account_action", "generate_recovery_codes");
      const assertion = await performPasskeyGet(ch);
      const res = await bountyApi.generateRecoveryCodes(assertion);
      setNewRecoveryCodes(res.recovery_codes);
      setStatusMsg("Generated 8 one-time recovery codes. Save them offline now.");
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to generate recovery codes");
    }
  };

  const handleCancelRecovery = async () => {
    setError(null);
    try {
      const ch = await bountyApi.createActionChallenge("account_action", "cancel_recovery");
      const assertion = await performPasskeyGet(ch);
      await bountyApi.cancelRecovery(assertion);
      setStatusMsg("Pending recovery cancelled.");
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to cancel recovery");
    }
  };

  return (
    <div className="ph-no-capture space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-bold tracking-tight">Dashboard</h1>
          <p className="ph-no-capture font-mono text-[12px] text-[#71717A]">{me.session.account_id}</p>
        </div>
        <Link to="/submit" className="fs-btn-primary">
          <Lock className="h-3.5 w-3.5" /> New report
        </Link>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[12.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          {statusMsg}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      <HoneypotConnectCard
        compact
        onTag40Ready={(t) => {
          if (!amendTag40) setAmendTag40(t);
        }}
      />

      {me.security.pending_recovery &&
        !me.security.pending_recovery.cancelled &&
        !me.security.pending_recovery.completed && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
            <div>
              <strong>Recovery in progress:</strong> activates at{" "}
              {new Date(me.security.pending_recovery.activates_at_ms).toUTCString()}. Cancel now if
              you did not start this.
            </div>
            <button type="button" onClick={() => void handleCancelRecovery()} className="fs-btn-danger">
              Cancel recovery
            </button>
          </div>
        )}

      {rl && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            { label: "Reports (24h)", v: `${rl.reports_24h.used} / ${rl.reports_24h.limit}` },
            { label: "Reports (7d)", v: `${rl.reports_7d.used} / ${rl.reports_7d.limit}` },
            { label: "Open", v: `${rl.open_disclosures.used} / ${rl.open_disclosures.limit}` },
            { label: "Replies (24h)", v: `${rl.messages_24h.used} / ${rl.messages_24h.limit}` },
            { label: "Files (24h)", v: `${rl.attachments_24h.used} / ${rl.attachments_24h.limit}` },
          ].map((m) => (
            <div key={m.label} className="fs-card p-3">
              <div className="fs-label">{m.label}</div>
              <div className="mt-1 font-mono text-[15px] font-bold tabular-nums">{m.v}</div>
            </div>
          ))}
        </div>
      )}

      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="text-[14px] font-semibold">My reports ({reports.length})</h2>
        </div>
        {reports.length === 0 ? (
          <div className="p-6 text-center text-[13px] text-[#71717A]">
            No reports submitted yet.
          </div>
        ) : (
          <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
            {reports.map((r) => (
              <div key={r.report_id} className="space-y-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[13px] font-semibold">{r.report_id}</span>
                    <span className="fs-pill-purple">{r.status}</span>
                    {r.severity && <span className="fs-pill-amber">{r.severity}</span>}
                    {r.reward_fort !== null && (
                      <span className="fs-pill-shielded">{r.reward_fort.toLocaleString()} FORT</span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleDownloadReceipt(r.report_id)}
                      className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                    >
                      <Download className="h-3 w-3" /> Receipt
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleToggleAttribution(r)}
                      className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                    >
                      <UserCheck className="h-3 w-3" />
                      {r.attribution_opt_in ? "Credit: public" : "Credit: anonymous"}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleReportDetail(r.report_id)}
                      className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                    >
                      <MessageSquare className="h-3 w-3" /> Details and reply
                    </button>
                  </div>
                </div>
                <div className="break-all font-mono text-[11px] text-[#71717A]">
                  {r.report_commitment}
                </div>

                {activeReportId === r.report_id && (
                  <div className="space-y-4">
                    {(() => {
                      const detail = reportDetails[r.report_id];
                      const ai = detail?.ai_triage_summary ?? null;
                      const isLoading = loadingDetailId === r.report_id;
                      const dupLabel =
                        ai?.duplicate_status === "unique"
                          ? "Unique"
                          : ai?.duplicate_status === "possible_duplicate"
                            ? "Possible duplicate"
                            : ai?.duplicate_status === "likely_duplicate"
                              ? "Likely duplicate"
                              : ai?.duplicate_status === "duplicate_with_new_impact"
                                ? "Duplicate with new impact"
                                : ai?.duplicate_status === "pending_human_review"
                                  ? "Pending human review"
                                  : null;
                      return (
                        <div className="rounded-lg border border-[#DDD5F3] bg-[#FAF8FF] p-3.5 dark:border-[#30244D] dark:bg-[#14111E]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <Sparkles className="h-3.5 w-3.5 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                              <span className="text-[12.5px] font-semibold">
                                Automated pre-triage summary
                              </span>
                              {ai && (
                                <span
                                  className={
                                    ai.status === "ready"
                                      ? "fs-pill-shielded"
                                      : ai.status === "pending"
                                        ? "fs-pill-amber"
                                        : "fs-pill-muted"
                                  }
                                >
                                  {ai.status}
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              disabled={isLoading}
                              onClick={() => void fetchReportDetail(r.report_id)}
                              className="fs-btn-secondary h-[26px] px-2 text-[11px]"
                            >
                              <RefreshCw className={`h-3 w-3 ${isLoading ? "animate-spin" : ""}`} />
                              Refresh
                            </button>
                          </div>

                          <div className="mt-2.5 flex items-start gap-2 rounded-md border border-[#F5D08A] bg-[#FFFBEB] px-3 py-2 text-[11.5px] leading-relaxed text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            <span>
                              {ai?.disclaimer ??
                                "Automated advisory pre-triage summary. A human reviewer at Grexie Treasury reviews every report independently and may disagree with this AI summary, severity assessment, or duplicate classification."}
                            </span>
                          </div>

                          {isLoading && !detail ? (
                            <div className="mt-3 text-[12px] text-[#71717A]">Loading...</div>
                          ) : !ai || ai.status !== "ready" ? (
                            <div className="mt-3 text-[12px] text-[#71717A]">
                              {ai?.status === "pending"
                                ? "Pre-triage is pending. Your report is queued for human review."
                                : "Automated pre-triage is not available for this report. A reviewer will triage it manually."}
                            </div>
                          ) : (
                            <div className="mt-3 space-y-2.5">
                              <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                                {ai.reported_severity && (
                                  <span className="fs-pill-muted">
                                    Reported: {ai.reported_severity}
                                  </span>
                                )}
                                {ai.assessed_severity && (
                                  <span className="fs-pill-purple">
                                    Assessed: {ai.assessed_severity}
                                  </span>
                                )}
                                {ai.agreement && (
                                  <span
                                    className={
                                      ai.agreement === "agrees" || ai.agreement === "upgrade"
                                        ? "fs-pill-shielded"
                                        : "fs-pill-amber"
                                    }
                                  >
                                    {ai.agreement}
                                  </span>
                                )}
                                {dupLabel && (
                                  <span
                                    className={
                                      ai.duplicate_status === "unique"
                                        ? "fs-pill-shielded"
                                        : "fs-pill-amber"
                                    }
                                  >
                                    {dupLabel}
                                  </span>
                                )}
                                {ai.recommended_band_fort && (
                                  <span className="fs-pill-muted font-mono">
                                    {ai.recommended_band_fort[0].toLocaleString()} to{" "}
                                    {ai.recommended_band_fort[1].toLocaleString()} FORT
                                  </span>
                                )}
                              </div>

                              {ai.ai_summary && (
                                <div className="rounded-md border border-[#E5E5E0] bg-white p-2.5 text-[12.5px] leading-relaxed text-[#18181B] dark:border-[#262932] dark:bg-[#101216] dark:text-[#E5E7EB]">
                                  <p className="whitespace-pre-wrap">{ai.ai_summary}</p>
                                </div>
                              )}

                              {ai.rationale && (
                                <p className="whitespace-pre-wrap text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                                  {ai.rationale}
                                </p>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })()}

                    <div className="ph-no-capture grid grid-cols-1 gap-4 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 md:grid-cols-2 dark:border-[#262932] dark:bg-[#101216]">
                      <div className="space-y-2">
                        <div className="fs-label">Encrypted reply or attachment</div>
                        <textarea
                          rows={3}
                          value={replyText}
                          onChange={(e) => setReplyText(e.target.value)}
                          placeholder="Write an encrypted follow-up..."
                          className="fs-input ph-no-capture text-[12px]"
                        />
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => void handleSendReply(r.report_id)}
                            className="fs-btn-primary h-[32px] px-3 text-[12px]"
                          >
                            Send reply
                          </button>
                          <label className="fs-btn-secondary h-[32px] cursor-pointer px-3 text-[12px]">
                            <Paperclip className="h-3.5 w-3.5" /> Attach file
                            <input
                              type="file"
                              className="ph-no-capture hidden"
                              onChange={(e) => {
                                const f = e.target.files?.[0];
                                if (f) void handleAttachFile(r.report_id, f);
                              }}
                            />
                          </label>
                        </div>
                      </div>

                      <div className="space-y-2">
                        <div className="fs-label">Update Mainnet payout tag (ft1...)</div>
                        <input
                          value={amendTag40}
                          onChange={(e) => setAmendTag40(e.target.value)}
                          placeholder="New Mainnet ft1... payout tag from Honeypot"
                          className="fs-input ph-no-capture font-mono text-[12px]"
                        />
                        <input
                          value={amendSeed}
                          onChange={(e) => setAmendSeed(e.target.value)}
                          placeholder="Local amendment seed (64 hex)"
                          type="password"
                          className="fs-input ph-no-capture font-mono text-[12px]"
                        />
                        <button
                          type="button"
                          onClick={() => void handleAmendPayout(r)}
                          className="fs-btn-secondary h-[32px] px-3 text-[12px]"
                        >
                          Sign and update payout tag
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
        <form onSubmit={(e) => void handleSaveProfile(e)} className="fs-card space-y-3 p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold">Public profile (optional)</h2>
            {me.profile?.handle && me.profile.visible && (
              <Link to={`/r/${me.profile.handle}`} className="fs-link font-mono text-[12px]">
                /r/{me.profile.handle}
              </Link>
            )}
          </div>
          <p className="text-[12px] text-[#71717A]">
            Only findings you opt into attributing appear on your public page.
          </p>
          <div>
            <label className="fs-label mb-1 block">Handle</label>
            <input
              value={handle}
              onChange={(e) => setHandle(e.target.value)}
              placeholder="your_handle"
              className="fs-input ph-no-capture font-mono"
            />
          </div>
          <div>
            <label className="fs-label mb-1 block">Bio</label>
            <textarea
              rows={2}
              value={bio}
              onChange={(e) => setBio(e.target.value)}
              maxLength={500}
              className="fs-input ph-no-capture"
            />
          </div>
          <div>
            <label className="fs-label mb-1 block">Links (one https:// URL per line)</label>
            <textarea
              rows={2}
              value={linksText}
              onChange={(e) => setLinksText(e.target.value)}
              placeholder="https://github.com/..."
              className="fs-input ph-no-capture font-mono text-[12px]"
            />
          </div>
          <label className="flex items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={visible}
              onChange={(e) => setVisible(e.target.checked)}
              className="ph-no-capture"
            />
            Show public profile
          </label>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className="fs-btn-primary">
              Save profile
            </button>
            <button
              type="button"
              onClick={async () => {
                await bountyApi.deleteProfile(true);
                setStatusMsg("Profile deleted and prior credits anonymized.");
                await onRefreshMe();
              }}
              className="fs-btn-danger"
            >
              Delete profile
            </button>
          </div>
        </form>

        <div className="fs-card space-y-4 p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold">Passkeys and recovery</h2>
            <span className="fs-pill-shielded">
              <ShieldCheck className="h-3 w-3" /> {me.security.passkeys.length} key(s)
            </span>
          </div>

          <div className="space-y-2">
            {me.security.passkeys.map((pk) => (
              <div
                key={pk.credential_id}
                className="flex items-center justify-between rounded-lg border border-[#E5E5E0] px-3 py-2 text-[12px] dark:border-[#262932]"
              >
                <div>
                  <div className="font-semibold">{pk.label}</div>
                  <div className="font-mono text-[11px] text-[#71717A]">
                    {pk.credential_id.slice(0, 18)}... (uses: {pk.sign_count})
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleRemovePasskey(pk.credential_id)}
                  className="fs-btn-danger h-[28px] px-2 text-[11px]"
                >
                  <Trash2 className="h-3 w-3" /> Remove
                </button>
              </div>
            ))}
          </div>

          {pendingBackupPasskey ? (
            <div className="space-y-2 rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[12.5px] text-[#157347] dark:border-[#1E4633] dark:bg-[#0F241A] dark:text-[#6EE7B7]">
              <div>
                Existing passkey verified. Register{" "}
                <strong>{pendingBackupPasskey.label}</strong> now:
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void handleAddPasskeyStep2()}
                  className="fs-btn-primary h-[32px] px-3 text-[12px]"
                >
                  <KeyRound className="h-3.5 w-3.5" /> Register backup passkey
                </button>
                <button
                  type="button"
                  onClick={() => setPendingBackupPasskey(null)}
                  className="fs-btn-secondary h-[32px] px-3 text-[12px]"
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <div className="flex gap-2">
              <input
                value={newKeyLabel}
                onChange={(e) => setNewKeyLabel(e.target.value)}
                placeholder="Backup passkey label"
                className="fs-input ph-no-capture"
              />
              <button
                type="button"
                onClick={() => void handleAddPasskeyStep1()}
                className="fs-btn-secondary whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" /> Add passkey
              </button>
            </div>
          )}

          <div className="ph-no-capture border-t border-[#E5E5E0] pt-3 dark:border-[#262932]">
            <div className="flex items-center justify-between">
              <span className="text-[12.5px] font-semibold">
                Recovery codes ({me.security.unused_recovery_codes} unused)
              </span>
              <button
                type="button"
                onClick={() => void handleGenerateRecoveryCodes()}
                className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
              >
                Generate 8 codes
              </button>
            </div>
            {newRecoveryCodes && (
              <div className="ph-no-capture mt-2 rounded-lg border border-[#F5D08A] bg-[#FFFBEB] p-3 font-mono text-[12px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
                <div className="mb-1 font-sans text-[11.5px] font-semibold">
                  Save offline now (shown once):
                </div>
                <div className="grid grid-cols-2 gap-1">
                  {newRecoveryCodes.map((c) => (
                    <div key={c}>{c}</div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="border-t border-[#E5E5E0] pt-3 dark:border-[#262932]">
            <div className="fs-label mb-2">MCP tokens ({me.oauth_tokens.length})</div>
            {me.oauth_tokens.length === 0 ? (
              <div className="text-[12px] text-[#71717A]">No active MCP tokens.</div>
            ) : (
              <div className="space-y-1.5">
                {me.oauth_tokens.map((t) => (
                  <div
                    key={t.token_id}
                    className="flex items-center justify-between rounded border border-[#E5E5E0] px-2.5 py-1.5 text-[11.5px] dark:border-[#262932]"
                  >
                    <div>
                      <div className="font-semibold">{t.client_name}</div>
                      <div className="font-mono text-[10.5px] text-[#71717A]">
                        {t.scopes.join(", ")}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        await bountyApi.revokeOAuthToken(t.token_id);
                        await onRefreshMe();
                      }}
                      className="fs-btn-danger h-[26px] px-2 text-[11px]"
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
