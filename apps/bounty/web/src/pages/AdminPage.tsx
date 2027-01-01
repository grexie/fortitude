import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Award,
  ExternalLink,
  KeyRound,
  RefreshCw,
  Rocket,
  ShieldCheck,
  X,
} from "lucide-react";
import { bountyApi, performPasskeyCreate, performPasskeyGet } from "../api/client";
import type { AuthMeResponse, PoolTelemetry, ReportSummary, SeverityLevel } from "../api/types";
import {
  bytesToHex,
  computeCutoverActionDigestHex,
  computeTag40PayeeCommitment,
  computeTipHashHex,
  computeTriageActionDigestHex,
  hexToBytes,
  validateFip119RationaleUrl,
} from "../crypto/pqBounty";
import { honeypotWallet } from "../wallet/honeypot";

interface AdminPageProps {
  me: AuthMeResponse | null;
  onRefreshMe: () => Promise<void>;
}

export const AdminPage: React.FC<AdminPageProps> = ({ me, onRefreshMe }) => {
  const [overview, setOverview] = useState<Record<string, unknown> | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [selectedReportId, setSelectedReportId] = useState("");
  const [decryptedText, setDecryptedText] = useState<string | null>(null);
  const [triageStatus, setTriageStatus] = useState("accepted");
  const [triageSeverity, setTriageSeverity] = useState<SeverityLevel>("high");
  const [triageReward, setTriageReward] = useState("1400");
  const [fixCommit, setFixCommit] = useState("");
  const [fixRelease, setFixRelease] = useState("v0.9.5");
  const [triageNotes, setTriageNotes] = useState("");

  const [pubTitle, setPubTitle] = useState("");
  const [pubSummary, setPubSummary] = useState("");
  const [pubFinding, setPubFinding] = useState("");
  const [pubSalt, setPubSalt] = useState("");

  const [tipModalOpen, setTipModalOpen] = useState(false);
  const [tipBucket, setTipBucket] = useState<"pre-mainnet" | "post-mainnet">("pre-mainnet");
  const [tipAmount, setTipAmount] = useState("1000");
  const [tipReportId, setTipReportId] = useState("");
  const [tipRecipientTag40, setTipRecipientTag40] = useState("");
  const [tipRecipientSalt, setTipRecipientSalt] = useState("");
  const [tipRecipientName, setTipRecipientName] = useState("");
  const [tipReason, setTipReason] = useState("");
  const [tipRationaleUrl, setTipRationaleUrl] = useState("");
  const [tipRationaleHash, setTipRationaleHash] = useState("");

  const [cutoverContract, setCutoverContract] = useState(
    "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
  );
  const [preparedCutover, setPreparedCutover] = useState<Record<string, unknown> | null>(null);
  const [importTxHash, setImportTxHash] = useState("");
  const [finalizeTxHash, setFinalizeTxHash] = useState("");

  const [lastApproval, setLastApproval] = useState<Record<string, unknown> | null>(null);

  // First-time admin enrollment (hidden by default; only shown when setup_complete === false)
  const [adminSetupComplete, setAdminSetupComplete] = useState(true);
  const [showEnroll, setShowEnroll] = useState(false);
  const [enrollMethods, setEnrollMethods] = useState<{
    honeypot_mldsa65: boolean;
    enroll_secret: boolean;
  } | null>(null);
  const [enrollMode, setEnrollMode] = useState<"honeypot" | "secret">("honeypot");
  const [enrollSecret, setEnrollSecret] = useState("");
  const [enrollWalletUrl, setEnrollWalletUrl] = useState<string | null>(null);
  const [pendingEnroll, setPendingEnroll] = useState<{
    regCh: Record<string, unknown>;
    method: "honeypot" | "secret";
    pubkeyHex?: string;
    signatureHex?: string;
    secret?: string;
  } | null>(null);

  // Backup admin passkey (2-step Safari-safe flow for already signed-in admin)
  const [pendingBackupKey, setPendingBackupKey] = useState<{
    confirmAssertion: Record<string, unknown>;
    regCh: Record<string, unknown>;
  } | null>(null);

  const loadOverview = async () => {
    if (!me || me.session.role !== "grexie_treasury_admin") return;
    setError(null);
    try {
      const ov = await bountyApi.getAdminOverview();
      setOverview(ov);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load admin overview");
    }
  };

  useEffect(() => {
    void loadOverview();
  }, [me?.session.account_id]);

  useEffect(() => {
    if (me?.session.role === "grexie_treasury_admin") return;
    let active = true;
    void bountyApi
      .getAdminStatus()
      .then((st) => {
        if (active) setAdminSetupComplete(Boolean(st.setup_complete));
      })
      .catch(() => {
        if (active) setAdminSetupComplete(true);
      });
    return () => {
      active = false;
    };
  }, [me?.session.role]);

  const handleAdminSignIn = async () => {
    setBusy(true);
    setError(null);
    try {
      const ch = await bountyApi.loginStart(true);
      const assertion = await performPasskeyGet(ch);
      await bountyApi.loginFinish(assertion, true);
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleEnroll = async () => {
    const next = !showEnroll;
    setShowEnroll(next);
    setError(null);
    setPendingEnroll(null);
    if (next && !enrollMethods) {
      try {
        const probe = await bountyApi.registerAdminStart();
        const methods = probe.enroll_methods as
          | { honeypot_mldsa65?: boolean; enroll_secret?: boolean }
          | undefined;
        const hp = Boolean(methods?.honeypot_mldsa65);
        const sec = Boolean(methods?.enroll_secret);
        setEnrollMethods({ honeypot_mldsa65: hp, enroll_secret: sec });
        if (!hp && sec) setEnrollMode("secret");
        else setEnrollMode("honeypot");
      } catch (e: unknown) {
        setError(e instanceof Error ? e.message : "Unable to load enrollment options");
      }
    }
  };

  const handleEnrollStep1Honeypot = async () => {
    setBusy(true);
    setError(null);
    setPendingEnroll(null);
    setEnrollWalletUrl(null);
    try {
      const regCh = await bountyApi.registerAdminStart();
      const chainId = Number(regCh.chain_id ?? 4314);
      const session =
        honeypotWallet.session?.publicKeyHex
          ? honeypotWallet.session
          : await honeypotWallet.connect((_uri, walletUrl) => setEnrollWalletUrl(walletUrl));
      setEnrollWalletUrl(null);
      if (!session.publicKeyHex) {
        throw new Error(
          "Honeypot session did not provide your ML-DSA-65 public key. Reconnect Honeypot and try again."
        );
      }
      const bindMsg = String(
        regCh.bind_message ??
          `fort:bounty:admin-passkey-bind:v1:${chainId}:${String(regCh.authority_epoch ?? 1)}:${String(regCh.challenge ?? "")}`
      );
      const sigHex = await honeypotWallet.signMessage(bindMsg, session.chainId);
      setPendingEnroll({
        regCh,
        method: "honeypot",
        pubkeyHex: session.publicKeyHex,
        signatureHex: sigHex,
      });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to sign enrollment challenge");
    } finally {
      setBusy(false);
    }
  };

  const handleEnrollStep1Secret = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setPendingEnroll(null);
    try {
      const cleaned = enrollSecret.trim();
      if (cleaned.length < 32) {
        throw new Error("Enrollment secret must be at least 32 characters.");
      }
      const regCh = await bountyApi.registerAdminStart();
      setPendingEnroll({
        regCh,
        method: "secret",
        secret: cleaned,
      });
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to prepare enrollment");
    } finally {
      setBusy(false);
    }
  };

  const handleEnrollStep2CreatePasskey = async () => {
    if (!pendingEnroll) return;
    setBusy(true);
    setError(null);
    try {
      // Fresh click gesture so Safari/Chrome allow navigator.credentials.create()
      const regPayload = await performPasskeyCreate(pendingEnroll.regCh, "Grexie Treasury Admin");
      const finishPayload: Record<string, unknown> = {
        ...regPayload,
        ...(pendingEnroll.method === "honeypot"
          ? {
              treasury_mldsa65_pubkey_hex: pendingEnroll.pubkeyHex,
              treasury_mldsa65_signature_hex: pendingEnroll.signatureHex,
            }
          : {
              enroll_secret: pendingEnroll.secret,
            }),
      };
      await bountyApi.registerAdminFinish(finishPayload);
      setPendingEnroll(null);
      setEnrollSecret("");
      setShowEnroll(false);
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Admin passkey enrollment failed");
    } finally {
      setBusy(false);
    }
  };

  const handleAdminAddBackupStep1 = async () => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const confirmCh = await bountyApi.createActionChallenge("account_action", "add_passkey");
      const confirmAssertion = await performPasskeyGet(confirmCh);
      const regCh = await bountyApi.createActionChallenge("add_passkey_register", "add_passkey");
      setPendingBackupKey({ confirmAssertion, regCh });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to confirm existing passkey");
    } finally {
      setBusy(false);
    }
  };

  const handleAdminAddBackupStep2 = async () => {
    if (!pendingBackupKey) return;
    setBusy(true);
    setError(null);
    try {
      const regPayload = await performPasskeyCreate(
        pendingBackupKey.regCh,
        "Grexie Treasury Backup"
      );
      await bountyApi.addPasskey({
        existing_passkey_assertion: pendingBackupKey.confirmAssertion,
        new_passkey_registration: regPayload,
      });
      setPendingBackupKey(null);
      setMsg("Backup admin passkey added.");
      await onRefreshMe();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to register backup admin passkey");
    } finally {
      setBusy(false);
    }
  };

  if (!me || me.session.role !== "grexie_treasury_admin") {
    const canHoneypot = enrollMethods?.honeypot_mldsa65 ?? true;
    const canSecret = enrollMethods?.enroll_secret ?? true;
    return (
      <div className="fs-card ph-no-capture mx-auto max-w-md space-y-4 p-6">
        <div className="space-y-2 text-center">
          <KeyRound className="mx-auto h-6 w-6 text-[#4E2A9E]" />
          <h1 className="text-[18px] font-bold">Admin</h1>
          <p className="text-[13px] text-[#52525B] dark:text-[#9CA3AF]">
            Sign in with your passkey to continue.
          </p>
        </div>

        {error && (
          <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
            {error}
          </div>
        )}

        <button
          type="button"
          disabled={busy}
          onClick={() => void handleAdminSignIn()}
          className="fs-btn-primary w-full justify-center"
        >
          <KeyRound className="h-4 w-4" />
          {busy && !showEnroll ? "Signing in..." : "Sign in with passkey"}
        </button>

        {!adminSetupComplete && (
          <>
            <div className="border-t border-[#E5E5E0] pt-3 text-center dark:border-[#262932]">
              <button
                type="button"
                onClick={() => void handleToggleEnroll()}
                className="text-[12px] font-medium text-[#71717A] hover:text-[#111113] dark:hover:text-white"
              >
                {showEnroll ? "Hide first-time admin setup" : "First-time admin setup"}
              </button>
            </div>

            {showEnroll && (
              <div className="space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 text-left dark:border-[#262932] dark:bg-[#101216]">
            {canHoneypot && canSecret && (
              <div className="flex gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setEnrollMode("honeypot");
                    setPendingEnroll(null);
                    setError(null);
                  }}
                  className={
                    enrollMode === "honeypot"
                      ? "fs-btn-primary h-[30px] flex-1 text-[11.5px]"
                      : "fs-btn-secondary h-[30px] flex-1 text-[11.5px]"
                  }
                >
                  Honeypot wallet
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setEnrollMode("secret");
                    setPendingEnroll(null);
                    setError(null);
                  }}
                  className={
                    enrollMode === "secret"
                      ? "fs-btn-primary h-[30px] flex-1 text-[11.5px]"
                      : "fs-btn-secondary h-[30px] flex-1 text-[11.5px]"
                  }
                >
                  Enrollment secret
                </button>
              </div>
            )}

            {!pendingEnroll ? (
              enrollMode === "honeypot" && canHoneypot ? (
                <div className="space-y-2.5">
                  <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                    Step 1: Sign the enrollment challenge with the authorized Grexie Treasury
                    wallet in Honeypot.
                  </p>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleEnrollStep1Honeypot()}
                    className="fs-btn-secondary w-full justify-center"
                  >
                    {busy ? "Waiting for Honeypot..." : "Connect Honeypot and sign"}
                  </button>
                  {enrollWalletUrl && (
                    <a
                      href={enrollWalletUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="fs-btn-primary w-full justify-center"
                    >
                      Open Honeypot <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              ) : canSecret ? (
                <form onSubmit={(e) => void handleEnrollStep1Secret(e)} className="space-y-2.5">
                  <p className="text-[12px] leading-relaxed text-[#52525B] dark:text-[#9CA3AF]">
                    Step 1: Enter the one-time operator enrollment secret.
                  </p>
                  <input
                    type="password"
                    autoComplete="off"
                    value={enrollSecret}
                    onChange={(e) => setEnrollSecret(e.target.value)}
                    placeholder="Operator enrollment secret"
                    required
                    className="fs-input ph-no-capture font-mono text-[12px]"
                  />
                  <button
                    type="submit"
                    disabled={busy || enrollSecret.trim().length < 32}
                    className="fs-btn-secondary w-full justify-center"
                  >
                    {busy ? "Preparing..." : "Continue to passkey setup"}
                  </button>
                </form>
              ) : (
                <p className="text-[12px] text-[#71717A]">
                  Admin enrollment is not configured on this server.
                </p>
              )
            ) : (
              <div className="space-y-2.5">
                <p className="text-[12px] font-medium text-[#157347] dark:text-[#6EE7B7]">
                  Step 2: Proof ready. Click below to create your Grexie Treasury passkey.
                </p>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleEnrollStep2CreatePasskey()}
                    className="fs-btn-emerald flex-1 justify-center"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    {busy ? "Creating passkey..." : "Create admin passkey"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setPendingEnroll(null)}
                    className="fs-btn-secondary"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
              </div>
            )}
          </>
        )}
      </div>
    );
  }

  const reports = (overview?.reports as ReportSummary[] | undefined) ?? [];
  const selectedReport = reports.find((r) => r.report_id === selectedReportId) ?? null;
  const selectedAi = selectedReport?.ai_assessment ?? null;
  const pendingTips = (overview?.pending_tips as Array<Record<string, unknown>> | undefined) ?? [];
  const poolTelemetry = overview?.pool_telemetry as PoolTelemetry | undefined;
  const reminders = (
    overview?.awaiting_publication_and_reminders as {
      reminders?: {
        pending_payout_over_3_days?: Array<Record<string, unknown>>;
        fixed_awaiting_publication_over_7_days?: Array<Record<string, unknown>>;
      };
    }
  )?.reminders;
  const dbEnc = overview?.db_encryption as { active_kid?: string; loaded_kids?: string[] } | undefined;

  const handleDecrypt = async (rid: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.adminDecryptReport(rid);
      setDecryptedText(String(res.plaintext_utf8 ?? res.pgp_armored ?? ""));
      setSelectedReportId(rid);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to decrypt report");
    } finally {
      setBusy(false);
    }
  };

  const handleReassessAi = async (rid: string) => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const res = await bountyApi.adminReassessReport(rid);
      const st = (res.ai_assessment as { status?: string })?.status ?? "unknown";
      setMsg(`Automated pre-triage updated for ${rid} (${st}).`);
      await loadOverview();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to run automated pre-triage");
    } finally {
      setBusy(false);
    }
  };

  const handleRecordTriage = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const rewardNum = Number(triageReward);
      const digestHex = computeTriageActionDigestHex({
        reportId: selectedReportId,
        status: triageStatus,
        severity: triageSeverity,
        rewardFort: rewardNum,
      });
      const ch = await bountyApi.createActionChallenge("admin_action", "triage_decision", digestHex);
      const assertion = await performPasskeyGet(ch);
      await bountyApi.adminRecordTriage({
        report_id: selectedReportId,
        status: triageStatus,
        severity: triageSeverity,
        reward_fort: rewardNum,
        fix_commit: fixCommit.trim() || undefined,
        fix_release: fixRelease.trim() || undefined,
        notes: triageNotes,
        passkey_assertion: assertion,
      });
      setMsg(`Saved triage decision for ${selectedReportId}.`);
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Triage decision failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      await bountyApi.adminPublish({
        report_id: selectedReportId,
        title: pubTitle,
        summary: pubSummary,
        finding: pubFinding,
        content_salt: pubSalt.trim(),
        fix_commit: fixCommit.trim() || undefined,
        fix_release: fixRelease.trim() || undefined,
        publish: true,
      });
      setMsg(`Published disclosure for ${selectedReportId}.`);
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Publication failed");
    } finally {
      setBusy(false);
    }
  };

  const handleScheduleTip = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      if (!validateFip119RationaleUrl(tipRationaleUrl)) {
        throw new Error("Rationale URL must be a commit-pinned GitHub blob URL.");
      }
      const amt = Number(tipAmount);
      const bucketId = tipBucket === "pre-mainnet" ? 0 : 1;
      const chainId = Number(overview?.active_chain_id ?? 4314);
      const contractAddr = String(
        overview?.active_bounty_contract ??
          "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
      );
      const genesisHashHex = String(
        overview?.active_genesis_hash ??
          "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
      );
      const tipNonce = Number(overview?.next_tip_nonce ?? 1);

      let reportCommHex = "00".repeat(32);
      let recipientCommHex = "";
      let effRecipientName = tipRecipientName.trim() || "anonymous researcher";

      if (tipReportId.trim()) {
        const linked = reports.find((r) => r.report_id === tipReportId.trim());
        if (!linked) {
          throw new Error(`Linked report ${tipReportId.trim()} not found in loaded reports.`);
        }
        reportCommHex = linked.report_commitment;
        recipientCommHex = linked.current_payee_commitment;
        effRecipientName = linked.attribution_opt_in ? effRecipientName : "anonymous researcher";
      } else {
        const saltBytes = hexToBytes(tipRecipientSalt.trim());
        const tagRes = computeTag40PayeeCommitment(tipRecipientTag40.trim(), saltBytes);
        recipientCommHex = bytesToHex(tagRes.commitment);
      }

      const tipHashHex = computeTipHashHex({
        chainId,
        genesisHashHex,
        contractAddress: contractAddr,
        reportCommitmentOrZeroHex: reportCommHex,
        recipientCommitmentHex: recipientCommHex,
        bucketId,
        amountFort: amt,
        tipNonce,
        recipientName: effRecipientName,
        reason: tipReason.trim(),
        rationaleUrl: tipRationaleUrl.trim(),
        rationaleHashHex: tipRationaleHash.trim(),
      });

      const ch = await bountyApi.createActionChallenge("admin_action", "schedule_tip", tipHashHex);
      const assertion = await performPasskeyGet(ch);
      const res = await bountyApi.adminScheduleTip({
        bucket: tipBucket,
        amount_fort: amt,
        report_id: tipReportId.trim() || undefined,
        recipient_payout_tag40: tipReportId.trim() ? undefined : tipRecipientTag40.trim(),
        recipient_salt: tipReportId.trim() ? undefined : tipRecipientSalt.trim(),
        recipient_name: tipRecipientName.trim() || undefined,
        reason: tipReason.trim(),
        rationale_url: tipRationaleUrl.trim(),
        rationale_hash: tipRationaleHash.trim(),
        passkey_assertion: assertion,
      });
      setTipModalOpen(false);
      setMsg(`Scheduled tip ${(res.tip as { tip_id?: string })?.tip_id ?? ""}.`);
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to schedule tip");
    } finally {
      setBusy(false);
    }
  };

  const handleBatchAndRequestTips = async () => {
    const ids = pendingTips.map((t) => String(t.tip_id)).filter(Boolean);
    if (ids.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const prepared = await bountyApi.adminPrepareTipBatch(ids);
      const bid = String((prepared.batch as { batch_id: string }).batch_id);
      const authReq = await bountyApi.adminRequestAuthorisation(bid);
      setLastApproval(authReq);
      setMsg(`Prepared tip batch ${bid}.`);
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Tip batch failed");
    } finally {
      setBusy(false);
    }
  };

  const handleRewrapDb = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.adminRewrapDbKeys();
      const rw = res.rewrap as { active_kid: string; rewrapped_items: number; rewrapped_blobs: number };
      setMsg(
        `Rewrapped ${rw.rewrapped_items} records and ${rw.rewrapped_blobs} blobs onto ${rw.active_kid}.`
      );
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "DB key rewrap failed");
    } finally {
      setBusy(false);
    }
  };

  const handleFlushBlockTsa = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.adminFlushBlockTsa();
      setMsg(`BlockTSA batch: ${JSON.stringify(res.status ?? "submitted")}`);
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "BlockTSA flush failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePrepareCutover = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await bountyApi.adminPrepareCutover(cutoverContract.trim());
      setPreparedCutover(res);
      setMsg(`Prepared cutover manifest ${String(res.cutover_id)}.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Cutover preparation failed");
    } finally {
      setBusy(false);
    }
  };

  const handleActivateCutover = async () => {
    if (!preparedCutover) return;
    setBusy(true);
    setError(null);
    try {
      const cutId = String(preparedCutover.cutover_id);
      const digestHex = computeCutoverActionDigestHex({
        cutoverId: cutId,
        bountyContract4134: cutoverContract.trim(),
        mainnetImportTxHash: importTxHash.trim(),
        mainnetFinalizeTxHash: finalizeTxHash.trim(),
      });
      const ch = await bountyApi.createActionChallenge("admin_action", "cutover_activate", digestHex);
      const assertion = await performPasskeyGet(ch);
      await bountyApi.adminActivateCutover({
        cutover_id: cutId,
        bounty_contract_4134: cutoverContract.trim(),
        mainnet_import_tx_hash: importTxHash.trim(),
        mainnet_finalize_tx_hash: finalizeTxHash.trim(),
        passkey_assertion: assertion,
      });
      setMsg("Mainnet 4134 phase activated.");
      await loadOverview();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Cutover activation failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="ph-no-capture space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-bold tracking-tight">Treasury triage</h1>
          <p className="font-mono text-[12px] text-[#71717A]">
            Epoch {me.session.authority_epoch ?? "?"} | DB key {dbEnc?.active_kid ?? "..."}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => setTipModalOpen(true)} className="fs-btn-emerald">
            <Award className="h-3.5 w-3.5" /> Award tip
          </button>
          {pendingBackupKey ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAdminAddBackupStep2()}
              className="fs-btn-primary"
            >
              <KeyRound className="h-3.5 w-3.5" /> Create backup passkey
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAdminAddBackupStep1()}
              className="fs-btn-secondary"
            >
              <KeyRound className="h-3.5 w-3.5" /> Add backup passkey
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleFlushBlockTsa()}
            className="fs-btn-secondary"
          >
            Flush BlockTSA
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleRewrapDb()}
            className="fs-btn-secondary"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Rewrap DB keys
          </button>
        </div>
      </div>

      {msg && (
        <div className="rounded-lg border border-[#CFE7D9] bg-[#EEF7F2] p-3 text-[12.5px] text-[#157347] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#6EE7B7]">
          {msg}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-[12.5px] text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {((reminders?.pending_payout_over_3_days?.length ?? 0) > 0 ||
        (reminders?.fixed_awaiting_publication_over_7_days?.length ?? 0) > 0) && (
        <div className="rounded-xl border border-[#F5D08A] bg-[#FFFBEB] p-4 text-[12.5px] text-[#92400E] dark:border-[#4D3B18] dark:bg-[#231B0B] dark:text-[#FBBF24]">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4" /> Pending reminders
          </div>
          <div className="mt-1">
            Payouts over 3 days: <strong>{reminders?.pending_payout_over_3_days?.length ?? 0}</strong>,
            fixed awaiting publication over 7 days:{" "}
            <strong>{reminders?.fixed_awaiting_publication_over_7_days?.length ?? 0}</strong>
          </div>
        </div>
      )}

      {lastApproval && (
        <div className="fs-card space-y-2 border-[#CFE7D9] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[#157347] dark:text-[#6EE7B7]">
              <ShieldCheck className="h-4 w-4" />
              Honeypot approval ready ({String(lastApproval.batch_id)})
            </div>
            <a
              href={String(lastApproval.honeypot_approval_url)}
              target="_blank"
              rel="noopener noreferrer"
              className="fs-btn-emerald"
            >
              Approve in Honeypot <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
          <div className="font-mono text-[11.5px] text-[#52525B] dark:text-[#A1A1AA]">
            Items: {String(lastApproval.item_count)}, Total:{" "}
            {Number(lastApproval.total_reward_fort ?? 0).toLocaleString()} FORT
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="fs-card overflow-hidden">
          <div className="fs-card-header">
            <h2 className="text-[14px] font-semibold">Reports ({reports.length})</h2>
          </div>
          <div className="divide-y divide-[#ECECE7] dark:divide-[#20232B]">
            {reports.map((r) => (
              <div key={r.report_id} className="flex items-center justify-between gap-2 p-3 text-[12px]">
                <div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono font-semibold">{r.report_id}</span>
                    {r.ai_assessment?.assessed_severity && (
                      <span className="fs-pill-purple">
                        AI: {r.ai_assessment.assessed_severity}
                        {r.ai_assessment.confidence !== null ? ` (${r.ai_assessment.confidence}%)` : ""}
                      </span>
                    )}
                    {r.ai_assessment?.prompt_injection_suspected && (
                      <span className="fs-pill-red">Injection flag</span>
                    )}
                  </div>
                  <div className="text-[#71717A]">
                    {r.status}, {r.severity ?? "untriaged"},{" "}
                    {r.reward_fort !== null ? `${r.reward_fort.toLocaleString()} FORT` : "0 FORT"}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleDecrypt(r.report_id)}
                  className="fs-btn-secondary h-[30px] px-2.5 text-[11.5px]"
                >
                  Open
                </button>
              </div>
            ))}
          </div>

          {selectedReport && (
            <div className="border-t border-[#E5E5E0] bg-[#F5F2FC]/40 p-3.5 text-[12px] dark:border-[#262932] dark:bg-[#191526]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#111113] dark:text-white">
                    Automated pre-triage (advisory)
                  </span>
                  {selectedAi?.agreement && (
                    <span
                      className={
                        selectedAi.agreement === "agrees"
                          ? "fs-pill-shielded"
                          : selectedAi.agreement === "out_of_scope"
                            ? "fs-pill-red"
                            : "fs-pill-amber"
                      }
                    >
                      {selectedAi.agreement}
                    </span>
                  )}
                  {selectedAi?.prompt_injection_suspected && (
                    <span className="fs-pill-red">Prompt injection suspected</span>
                  )}
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleReassessAi(selectedReport.report_id)}
                  className="fs-btn-secondary h-[28px] px-2.5 text-[11px]"
                >
                  <RefreshCw className="h-3 w-3" /> Re-run
                </button>
              </div>

              {selectedAi && selectedAi.status === "completed" ? (
                <div className="mt-2.5 space-y-2.5">
                  {selectedAi.ai_summary && (
                    <div className="rounded-lg border border-[#D8CCF3] bg-white p-2.5 text-[12.5px] leading-relaxed text-[#111113] dark:border-[#362759] dark:bg-[#12101B] dark:text-[#F4F4F5]">
                      <div className="fs-label mb-1">Summary</div>
                      <p className="whitespace-pre-wrap">{selectedAi.ai_summary}</p>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11.5px]">
                    <span>
                      {selectedAi.reported_severity ?? "unspecified"} to{" "}
                      <strong>{selectedAi.assessed_severity}</strong>
                    </span>
                    <span>Confidence: {selectedAi.confidence ?? 0}%</span>
                    {selectedAi.recommended_band_fort && (
                      <span>
                        Band: {selectedAi.recommended_band_fort[0].toLocaleString()} to{" "}
                        {selectedAi.recommended_band_fort[1].toLocaleString()} FORT
                      </span>
                    )}
                  </div>

                  {selectedAi.duplicate_status && (
                    <div className="rounded-lg border border-[#E5E5E0] bg-white p-2.5 dark:border-[#262932] dark:bg-[#101216]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="fs-label">Duplicate check</span>
                        <span
                          className={
                            selectedAi.duplicate_status === "unique"
                              ? "fs-pill-shielded"
                              : selectedAi.duplicate_status === "likely_duplicate"
                                ? "fs-pill-red"
                                : "fs-pill-amber"
                          }
                        >
                          {selectedAi.duplicate_status === "unique"
                            ? "Unique"
                            : selectedAi.duplicate_status === "possible_duplicate"
                              ? "Possible duplicate"
                              : selectedAi.duplicate_status === "likely_duplicate"
                                ? "Likely duplicate"
                                : "Duplicate with new impact"}
                        </span>
                        <span className="font-mono text-[11px] text-[#71717A]">
                          ({selectedAi.prior_findings_compared} compared)
                        </span>
                      </div>
                      {selectedAi.duplicate_of_report_ids.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="text-[11.5px] text-[#71717A]">Matches:</span>
                          {selectedAi.duplicate_of_report_ids.map((matchId) => (
                            <button
                              key={matchId}
                              type="button"
                              onClick={() => void handleDecrypt(matchId)}
                              className="fs-pill-purple cursor-pointer font-mono hover:underline"
                            >
                              {matchId}
                            </button>
                          ))}
                        </div>
                      )}
                      {selectedAi.duplicate_reasoning && (
                        <p className="mt-1.5 whitespace-pre-wrap text-[12px] text-[#52525B] dark:text-[#A1A1AA]">
                          {selectedAi.duplicate_reasoning}
                        </p>
                      )}
                    </div>
                  )}

                  {selectedAi.rationale && (
                    <p className="whitespace-pre-wrap text-[#3F3F46] dark:text-[#D4D4D8]">
                      {selectedAi.rationale}
                    </p>
                  )}
                  {selectedAi.verification_checks.length > 0 && (
                    <div>
                      <div className="fs-label mb-1">Verification checks</div>
                      <ul className="list-disc space-y-0.5 pl-4 text-[#52525B] dark:text-[#A1A1AA]">
                        {selectedAi.verification_checks.map((chk, idx) => (
                          <li key={idx}>{chk}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <p className="mt-2 text-[#71717A]">
                  Status: {selectedAi?.status ?? "not run"}
                  {selectedAi?.error ? ` (${selectedAi.error})` : ""}
                </p>
              )}
            </div>
          )}

          {decryptedText !== null && (
            <div className="ph-no-capture border-t border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
              <div className="fs-label mb-1">Decrypted report ({selectedReportId})</div>
              <pre className="ph-no-capture max-h-56 overflow-auto whitespace-pre-wrap font-mono text-[11.5px]">
                {decryptedText}
              </pre>
            </div>
          )}
        </div>

        <div className="space-y-4">
          <form onSubmit={(e) => void handleRecordTriage(e)} className="fs-card ph-no-capture space-y-3 p-4">
            <h2 className="text-[14px] font-semibold">Record triage decision</h2>
            <input
              value={selectedReportId}
              onChange={(e) => setSelectedReportId(e.target.value)}
              placeholder="report_id (brpt_...)"
              required
              className="fs-input ph-no-capture font-mono"
            />
            <div className="grid grid-cols-3 gap-2">
              <select
                value={triageStatus}
                onChange={(e) => setTriageStatus(e.target.value)}
                className="fs-input ph-no-capture"
              >
                {[
                  "triaging",
                  "accepted",
                  "fixed",
                  "awaiting_publication",
                  "duplicate",
                  "rejected",
                  "invalid",
                  "informative",
                ].map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              <select
                value={triageSeverity}
                onChange={(e) => setTriageSeverity(e.target.value as SeverityLevel)}
                className="fs-input ph-no-capture"
              >
                {["critical", "high", "medium", "low", "info"].map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              <input
                type="number"
                value={triageReward}
                onChange={(e) => setTriageReward(e.target.value)}
                placeholder="FORT"
                className="fs-input ph-no-capture font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={fixCommit}
                onChange={(e) => setFixCommit(e.target.value)}
                placeholder="Fix commit SHA"
                className="fs-input ph-no-capture font-mono"
              />
              <input
                value={fixRelease}
                onChange={(e) => setFixRelease(e.target.value)}
                placeholder="Fix release (v0.9.5)"
                className="fs-input ph-no-capture font-mono"
              />
            </div>
            <textarea
              rows={2}
              value={triageNotes}
              onChange={(e) => setTriageNotes(e.target.value)}
              placeholder="Private triage notes"
              className="fs-input ph-no-capture"
            />
            <button type="submit" disabled={busy || !selectedReportId} className="fs-btn-primary">
              Sign and save decision
            </button>
          </form>

          <form onSubmit={(e) => void handlePublish(e)} className="fs-card ph-no-capture space-y-2.5 p-4">
            <h2 className="text-[14px] font-semibold">Verify and publish disclosure</h2>
            <input
              value={pubTitle}
              onChange={(e) => setPubTitle(e.target.value)}
              placeholder="Public advisory title"
              required
              className="fs-input ph-no-capture"
            />
            <input
              value={pubSummary}
              onChange={(e) => setPubSummary(e.target.value)}
              placeholder="Short summary"
              className="fs-input ph-no-capture"
            />
            <textarea
              rows={3}
              value={pubFinding}
              onChange={(e) => setPubFinding(e.target.value)}
              placeholder="Exact finding UTF-8 text"
              required
              className="fs-input ph-no-capture font-mono text-[12px]"
            />
            <input
              value={pubSalt}
              onChange={(e) => setPubSalt(e.target.value)}
              placeholder="64-hex contentSalt"
              required
              className="fs-input ph-no-capture font-mono"
            />
            <button type="submit" disabled={busy || !selectedReportId} className="fs-btn-emerald">
              Verify and publish
            </button>
          </form>
        </div>
      </div>

      <div className="fs-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-[14px] font-semibold">
              Pending contributor tips ({pendingTips.length})
            </h2>
            <p className="text-[12px] text-[#71717A]">
              Available bounty pool:{" "}
              {(poolTelemetry?.available_fort ?? 0).toLocaleString()} FORT (Pending:{" "}
              {(poolTelemetry?.reserved_pending_fort ?? 0).toLocaleString()} FORT)
            </p>
          </div>
          <button
            type="button"
            disabled={busy || pendingTips.length === 0}
            onClick={() => void handleBatchAndRequestTips()}
            className="fs-btn-primary"
          >
            Batch and request approval
          </button>
        </div>
        {pendingTips.length > 0 && (
          <div className="mt-3 divide-y divide-[#ECECE7] text-[12px] dark:divide-[#20232B]">
            {pendingTips.map((t) => (
              <div key={String(t.tip_id)} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold">{String(t.tip_id)}</span>
                  <span className="fs-pill-shielded">{Number(t.amount_fort).toLocaleString()} FORT</span>
                  <span className="fs-pill-purple">{String(t.bucket)}</span>
                  <span>{String(t.reason)}</span>
                </div>
                <span className="font-mono text-[11px] text-[#71717A]">
                  {String(t.recipient_name)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="fs-card space-y-3 p-4">
        <div className="flex items-center gap-2">
          <Rocket className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
          <h2 className="text-[14px] font-semibold">Mainnet 4134 cutover</h2>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={cutoverContract}
            onChange={(e) => setCutoverContract(e.target.value)}
            placeholder="Mainnet 4134 FortitudeBugBountyProxy address"
            className="fs-input ph-no-capture flex-1 font-mono"
          />
          <button
            type="button"
            disabled={busy || !cutoverContract.trim()}
            onClick={() => void handlePrepareCutover()}
            className="fs-btn-secondary"
          >
            1. Export manifest
          </button>
        </div>

        {preparedCutover && (
          <div className="ph-no-capture space-y-3 rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3.5 text-[12px] dark:border-[#262932] dark:bg-[#101216]">
            <div className="break-all font-mono">
              cutover: {String(preparedCutover.cutover_id)}, anchors:{" "}
              {String(preparedCutover.anchor_count)}, sha3:{" "}
              {String(preparedCutover.manifest_sha3_hex)}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                value={importTxHash}
                onChange={(e) => setImportTxHash(e.target.value)}
                placeholder="importPreMainnetAnchors tx hash"
                className="fs-input ph-no-capture font-mono"
              />
              <input
                value={finalizeTxHash}
                onChange={(e) => setFinalizeTxHash(e.target.value)}
                placeholder="finalizePreMainnetImport tx hash"
                className="fs-input ph-no-capture font-mono"
              />
            </div>
            <button
              type="button"
              disabled={busy || !importTxHash.trim() || !finalizeTxHash.trim()}
              onClick={() => void handleActivateCutover()}
              className="fs-btn-emerald"
            >
              2. Confirm and switch to Mainnet
            </button>
          </div>
        )}
      </div>

      <div className="fs-card ph-no-capture space-y-3 p-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-[14px] font-semibold">
              Connected MCP tokens ({me.oauth_tokens.length})
            </h2>
            <p className="text-[12px] text-[#71717A]">
              Active 30-day OAuth 2.1 MCP tokens bound to your Grexie Treasury admin account.
            </p>
          </div>
        </div>
        {me.oauth_tokens.length === 0 ? (
          <div className="text-[12.5px] text-[#71717A]">No active MCP tokens.</div>
        ) : (
          <div className="space-y-2">
            {me.oauth_tokens.map((t) => (
              <div
                key={t.token_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E5E5E0] px-3 py-2 text-[12px] dark:border-[#262932]"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="font-semibold text-[#111113] dark:text-white">
                    {t.client_name}
                  </div>
                  <div className="break-all font-mono text-[11px] text-[#71717A]">
                    {t.scopes.join(", ")} (expires{" "}
                    {new Date(t.expires_at_ms).toISOString().slice(0, 10)})
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    setError(null);
                    try {
                      await bountyApi.revokeOAuthToken(t.token_id);
                      setMsg(`Revoked MCP token for ${t.client_name}.`);
                      await onRefreshMe();
                    } catch (e: unknown) {
                      setError(e instanceof Error ? e.message : "Failed to revoke token");
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="fs-btn-danger h-[28px] px-2.5 text-[11.5px]"
                >
                  Revoke
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {tipModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          onClick={() => setTipModalOpen(false)}
        >
          <div
            className="fs-card w-full max-w-xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="fs-card-header">
              <div className="flex items-center gap-2">
                <Award className="h-4 w-4 text-[#157347]" />
                <h2 className="text-[14px] font-semibold">
                  Award contributor tip (max {tipBucket === "pre-mainnet" ? "10,000" : "5,000"} FORT)
                </h2>
              </div>
              <button type="button" onClick={() => setTipModalOpen(false)} className="p-1">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={(e) => void handleScheduleTip(e)} className="space-y-3 p-4">
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="fs-label mb-1 block">Bucket</label>
                  <select
                    value={tipBucket}
                    onChange={(e) => setTipBucket(e.target.value as "pre-mainnet" | "post-mainnet")}
                    className="fs-input"
                  >
                    <option value="pre-mainnet">Pre-mainnet</option>
                    <option value="post-mainnet">Post-mainnet</option>
                  </select>
                </div>
                <div>
                  <label className="fs-label mb-1 block">Amount (FORT)</label>
                  <input
                    type="number"
                    min={1}
                    max={tipBucket === "pre-mainnet" ? 10000 : 5000}
                    value={tipAmount}
                    onChange={(e) => setTipAmount(e.target.value)}
                    required
                    className="fs-input ph-no-capture font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="fs-label mb-1 block">Linked report ID (optional)</label>
                <input
                  value={tipReportId}
                  onChange={(e) => setTipReportId(e.target.value)}
                  placeholder="brpt_... (leave blank for standalone tip)"
                  className="fs-input ph-no-capture font-mono"
                />
              </div>

              {!tipReportId.trim() && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <input
                    value={tipRecipientTag40}
                    onChange={(e) => setTipRecipientTag40(e.target.value)}
                    placeholder="Recipient Mainnet ft1... tag40"
                    required
                    className="fs-input ph-no-capture font-mono text-[12px]"
                  />
                  <input
                    value={tipRecipientSalt}
                    onChange={(e) => setTipRecipientSalt(e.target.value)}
                    placeholder="64-hex payeeSalt"
                    required
                    className="fs-input ph-no-capture font-mono text-[12px]"
                  />
                </div>
              )}

              <div>
                <label className="fs-label mb-1 block">Recipient name</label>
                <input
                  value={tipRecipientName}
                  onChange={(e) => setTipRecipientName(e.target.value)}
                  placeholder="anonymous researcher"
                  className="fs-input ph-no-capture"
                />
              </div>

              <div>
                <label className="fs-label mb-1 block">Reason (max 280 chars)</label>
                <input
                  value={tipReason}
                  onChange={(e) => setTipReason(e.target.value)}
                  maxLength={280}
                  required
                  placeholder="Why this contributor is receiving a tip"
                  className="fs-input ph-no-capture"
                />
              </div>

              <div>
                <label className="fs-label mb-1 block">Commit-pinned GitHub rationale URL</label>
                <input
                  value={tipRationaleUrl}
                  onChange={(e) => setTipRationaleUrl(e.target.value)}
                  required
                  placeholder="https://github.com/owner/repo/blob/<40-hex-sha>/path"
                  className="fs-input ph-no-capture font-mono text-[12px]"
                />
              </div>

              <div>
                <label className="fs-label mb-1 block">SHA3-256 rationale hash (64 hex)</label>
                <input
                  value={tipRationaleHash}
                  onChange={(e) => setTipRationaleHash(e.target.value)}
                  required
                  placeholder="64-hex SHA3-256 digest"
                  className="fs-input ph-no-capture font-mono text-[12px]"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setTipModalOpen(false)} className="fs-btn-secondary">
                  Cancel
                </button>
                <button type="submit" disabled={busy} className="fs-btn-emerald">
                  Sign and schedule tip
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
