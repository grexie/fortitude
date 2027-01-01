import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Coins,
  Crown,
  ExternalLink,
  KeyRound,
  Link2,
  RefreshCcw,
  ShieldCheck,
  UserPlus,
  Users,
} from "lucide-react";
import {
  DAO_POOLS,
  NETWORKS,
  type DaoStateSnapshot,
  type ParticipantRecord,
  type PoolId,
} from "../api/types";
import {
  type BootstrapDisclosureInput,
  parseAndValidateForts3,
  parseFortToWei,
  shortHex,
  validateBootstrapDisclosure,
} from "../codec/fip4";
import {
  encodeEnablePermissionlessCalldata,
  encodeFundPoolCalldata,
  encodeLinkAliasCalldata,
  encodeRefreshMyActivityCalldata,
  encodeRegisterParticipantCalldata,
  encodeRenounceGrantAuthorityCalldata,
  encodeRevokeGrantCalldata,
  encodeSetReputationCalldata,
  encodeSyncDecayedReputationCalldata,
  isGrantAuthorityCaller,
} from "../api/daoClient";
import { formatErrorDetails } from "../analytics/consoleSanitizer";
import { BootstrapDisclosureFields } from "../components/BootstrapDisclosureFields";
import { CopyButton } from "../components/StatusPill";
import { HONEYPOT_ORIGIN, honeypotWallet, type HoneypotSession } from "../wallet/honeypot";

interface ReputationPageProps {
  snapshot: DaoStateSnapshot;
  walletSession: HoneypotSession | null;
  myCallerTag: string | null;
  myParticipant: ParticipantRecord | null;
  onExecuteTx: (label: string, dataHex: string, attachedValueWei?: bigint) => Promise<string | null>;
}

const EMPTY_DISCLOSURE: BootstrapDisclosureInput = {
  targetName: "",
  reason: "",
  rationaleUrl: "",
  rationaleHash: "",
};

export const ReputationPage: React.FC<ReputationPageProps> = ({
  snapshot,
  walletSession,
  myCallerTag,
  myParticipant,
  onExecuteTx,
}) => {
  const isAuthority = Boolean(
    walletSession &&
      isGrantAuthorityCaller(myCallerTag ?? myParticipant?.callerTag, snapshot.grantAuthority)
  );
  // Open Participant Registration state
  const [handle, setHandle] = useState(myParticipant?.handle || "");
  const [profileUri, setProfileUri] = useState(myParticipant?.profileUri || "");
  const [forts3Input, setForts3Input] = useState("");
  const [callerTagInput, setCallerTagInput] = useState("");
  const [zkProofHex, setZkProofHex] = useState("");

  // Optional FRC-135 Alias Linking (P2-2)
  const [aliasShortAddr, setAliasShortAddr] = useState("");
  const [aliasPkHex, setAliasPkHex] = useState("");
  const [aliasSigHex, setAliasSigHex] = useState("");

  const effectiveCallerTag = useMemo(
    () => (callerTagInput.trim() || myCallerTag || myParticipant?.callerTag || "").trim(),
    [callerTagInput, myCallerTag, myParticipant?.callerTag]
  );

  // Grexie Initial Grant Authority Console state (v0.9.5 G1: mandatory 4-field disclosure + 7d timelock)
  const [repTarget, setRepTarget] = useState("");
  const [repValBps, setRepValBps] = useState(10000);
  const [repUnits, setRepUnits] = useState(1);
  const [repRevBps, setRepRevBps] = useState(5000);
  const [repDisclosure, setRepDisclosure] = useState<BootstrapDisclosureInput>(EMPTY_DISCLOSURE);

  const [fundPoolId, setFundPoolId] = useState<PoolId>(1);
  const [fundAmount, setFundAmount] = useState("100000");

  const [revokeProposalId, setRevokeProposalId] = useState("");
  const [revokeFraudSlash, setRevokeFraudSlash] = useState(false);
  const [revokeDisclosure, setRevokeDisclosure] =
    useState<BootstrapDisclosureInput>(EMPTY_DISCLOSURE);

  const [busy, setBusy] = useState<string | null>(null);
  const [fetchingTag40, setFetchingTag40] = useState(false);
  const [txResult, setTxResult] = useState<{ label: string; hash: string } | null>(null);
  const [txError, setTxError] = useState<string | null>(null);

  const handleFetchTag40 = async () => {
    if (!walletSession || !snapshot.daoContract) return;
    setTxError(null);
    setFetchingTag40(true);
    try {
      const res = await honeypotWallet.getTag40(
        snapshot.chainId,
        snapshot.daoContract,
        "FortitudeGrantsDAO"
      );
      setCallerTagInput(res.tag40);
    } catch (e: unknown) {
      console.error("[grants:reputation] fort_getTag40 failed", formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Failed to fetch DAO tag40 from Honeypot");
    } finally {
      setFetchingTag40(false);
    }
  };

  const forts3Check = useMemo(() => {
    if (!forts3Input.trim()) return null;
    try {
      return { ok: true as const, parsed: parseAndValidateForts3(forts3Input) };
    } catch (e: unknown) {
      return {
        ok: false as const,
        error: e instanceof Error ? e.message : "Invalid forts3: address",
      };
    }
  }, [forts3Input]);

  const repDisclosureCheck = useMemo(
    () => validateBootstrapDisclosure(repDisclosure),
    [repDisclosure]
  );
  const revokeDisclosureCheck = useMemo(
    () => validateBootstrapDisclosure(revokeDisclosure),
    [revokeDisclosure]
  );

  const runTx = async (label: string, dataHex: string, valueWei = 0n) => {
    setTxError(null);
    setTxResult(null);
    setBusy(label);
    try {
      const hash = await onExecuteTx(label, dataHex, valueWei);
      if (hash) setTxResult({ label, hash });
    } catch (e: unknown) {
      console.error(`[grants:reputation] ${label} failed`, formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Transaction failed");
    } finally {
      setBusy(null);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!walletSession) {
      setTxError("Connect your Honeypot wallet first.");
      return;
    }
    if (!effectiveCallerTag) {
      setTxError(
        "DAO tag40 (ft1... Base36) or 32-byte raw caller tag is required for registerParticipant."
      );
      return;
    }
    if (!zkProofHex.trim()) {
      setTxError(
        "L2 STARK Proof-of-Possession (zkProofHex) is required for hardened registerParticipant."
      );
      return;
    }
    try {
      const data = encodeRegisterParticipantCalldata({
        handle,
        profileUri,
        forts3Address: forts3Input,
        callerTagHex: effectiveCallerTag,
        zkProofHex,
      });
      await runTx("Register Participant Profile", data);
    } catch (e: unknown) {
      console.error("[grants:reputation] registerParticipant failed", formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Invalid registration input");
    }
  };

  const handleLinkAlias = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const data = encodeLinkAliasCalldata({
        shortAddr: aliasShortAddr,
        mlDsaPkHex: aliasPkHex,
        mlDsaSigHex: aliasSigHex,
      });
      await runTx("Link FRC-135 Alias", data);
    } catch (e: unknown) {
      console.error("[grants:reputation] linkAlias failed", formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Invalid alias parameters");
    }
  };

  const handleSetReputation = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const data = encodeSetReputationCalldata({
        accountTagHex: repTarget,
        validatorBps: repValBps,
        storageUnits: repUnits,
        reviewerBps: repRevBps,
        disclosure: repDisclosure,
        chainId: snapshot.chainId,
        daoContract: snapshot.daoContract,
      });
      await runTx("Schedule Reputation Update (7d Timelock)", data);
    } catch (e: unknown) {
      console.error("[grants:reputation] setReputation failed", formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Invalid reputation or disclosure parameters");
    }
  };

  const handleFundPool = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const wei = parseFortToWei(fundAmount);
      if (wei <= 0n) throw new Error("Funding amount must be positive");
      await runTx(`Fund Pool ${fundPoolId} (FIP-115)`, encodeFundPoolCalldata(fundPoolId), wei);
    } catch (e: unknown) {
      console.error("[grants:reputation] fundPool failed", formatErrorDetails(e));
      setTxError(e instanceof Error ? e.message : "Invalid funding amount");
    }
  };

  const net = NETWORKS[snapshot.chainId];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#E5E5E0] pb-3.5 dark:border-[#20242C]">
        <div>
          <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[#111113] dark:text-white">
            Open Registration, Reputation &amp; Initial Grant Authority
          </h1>
          <p className="mt-0.5 text-[12.5px] text-[#71717A] dark:text-[#8B949E]">
            Anyone can register a profile with a validated Honeypot{" "}
            <code className="font-mono">forts3:</code> receiving address. Voting power uses
            deterministic decay-adjusted per-voter history (G2) with an O(20) water-filling
            concentration cap.
          </p>
        </div>
        {walletSession && myParticipant?.registered && (
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={() =>
              void runTx("Refresh My Activity", encodeRefreshMyActivityCalldata())
            }
            className="fs-btn-secondary text-[12px]"
            title="Calls refreshMyActivity() to renew your 90-day reputation decay anchor"
          >
            <RefreshCcw className="h-3.5 w-3.5" />
            Refresh My Activity
          </button>
        )}
      </div>

      {txResult && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#D1E7DD] bg-[#F0F9F4] px-4 py-2.5 text-[12.5px] text-[#0F5132] dark:border-[#1E3A2F] dark:bg-[#10241C] dark:text-[#7CE0B0]">
          <span className="flex items-start gap-2 font-medium leading-relaxed">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              {txResult.label} submitted, Tx:{" "}
              <code className="font-mono">{shortHex(txResult.hash, 12, 8)}</code>
            </span>
          </span>
          <a
            href={`${net.explorerUrl}/tx/${txResult.hash}`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-semibold underline"
          >
            View on Fortscan <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      )}

      {txError && (
        <div className="rounded-lg border border-[#F5C2C7] bg-[#FEF2F2] px-4 py-2.5 text-[12.5px] font-medium text-[#991B1B] dark:border-[#4C1D24] dark:bg-[#2A1216] dark:text-[#FCA5A5]">
          {txError}
        </div>
      )}

      {/* Open Participant Registration + Sound Reputation Model */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <form onSubmit={handleRegister} className="fs-card overflow-hidden lg:col-span-7">
          <div className="fs-card-header">
            <h2 className="flex items-center gap-2 text-[14px] font-semibold text-[#111113] dark:text-white">
              <UserPlus className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
              {myParticipant?.registered
                ? "Update Your Participant Profile"
                : "Register Open Participant Profile"}
            </h2>
            <a
              href={HONEYPOT_ORIGIN}
              target="_blank"
              rel="noreferrer"
              className="fs-link inline-flex items-center gap-1 text-[12px] font-medium"
            >
              Copy forts3: from Honeypot <ExternalLink className="h-3 w-3" />
            </a>
          </div>

          <div className="space-y-4 p-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="fs-label mb-1 block">Handle / Team Name</label>
                <input
                  value={handle}
                  onChange={(e) => setHandle(e.target.value)}
                  maxLength={64}
                  placeholder="e.g. alice.dev or pq-research-lab"
                  data-pii="true"
                  className="ph-no-capture fs-input"
                  required
                />
              </div>
              <div>
                <label className="fs-label mb-1 block">Profile / GitHub / Website URL</label>
                <input
                  value={profileUri}
                  onChange={(e) => setProfileUri(e.target.value)}
                  placeholder="https://github.com/..."
                  data-pii="true"
                  className="ph-no-capture fs-input font-mono text-[12px]"
                />
              </div>
            </div>

            <div>
              <label className="fs-label mb-1 block">
                Honeypot Shielded Receiving Address (<code className="font-mono">forts3:...</code>)
              </label>
              <textarea
                rows={3}
                value={forts3Input}
                onChange={(e) => setForts3Input(e.target.value)}
                placeholder="forts3:... (2,147-character FIP-118 ML-KEM-1024 checksummed shielded address copied from Honeypot)"
                data-pii="true"
                className="ph-no-capture fs-input font-mono text-[11.5px]"
                required
              />
              {forts3Check && (
                <div
                  data-pii="true"
                  className={`ph-no-capture mt-1.5 flex items-center gap-1.5 text-[12px] font-medium ${
                    forts3Check.ok
                      ? "text-[#198754] dark:text-[#56D39A]"
                      : "text-[#DC3545] dark:text-[#F87171]"
                  }`}
                >
                  {forts3Check.ok ? (
                    <>
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Valid FIP-118 ML-KEM-1024 forts3: address, Display ID:{" "}
                      <code className="font-mono">
                        {shortHex(forts3Check.parsed.displayId, 14, 8)}
                      </code>
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="h-3.5 w-3.5" />
                      {forts3Check.error}
                    </>
                  )}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <div className="mb-1 flex items-center justify-between gap-2">
                  <label className="fs-label block">
                    DAO Caller Tag (<code className="font-mono">tag40</code>)
                  </label>
                  {walletSession && snapshot.daoContract && (
                    <button
                      type="button"
                      disabled={fetchingTag40}
                      onClick={() => void handleFetchTag40()}
                      className="fs-link text-[11px] font-medium"
                    >
                      {fetchingTag40 ? "Requesting…" : "Fetch ft1… from Honeypot"}
                    </button>
                  )}
                </div>
                <input
                  value={callerTagInput || myCallerTag || myParticipant?.callerTag || ""}
                  onChange={(e) => setCallerTagInput(e.target.value)}
                  placeholder="ft1... (65-char DAO tag40 from Honeypot)"
                  data-pii="true"
                  className="ph-no-capture fs-input font-mono text-[11.5px]"
                  required
                />
              </div>
              <div>
                <label className="fs-label mb-1 block">
                  L2 STARK PoP Proof (<code className="font-mono">zkProofHex</code>)
                </label>
                <input
                  value={zkProofHex}
                  onChange={(e) => setZkProofHex(e.target.value)}
                  placeholder="0x... (FIP-114 L2 STARK proof binding spend_pk & caller_tag)"
                  data-pii="true"
                  className="ph-no-capture fs-input font-mono text-[11.5px]"
                  required
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E5E5E0] pt-3 dark:border-[#20242C]">
              <span
                data-pii="true"
                className="ph-no-capture text-[12px] text-[#71717A] dark:text-[#8B949E]"
              >
                {walletSession
                  ? `Connected Honeypot: ${shortHex(walletSession.fortAddress, 12, 8)} (display linking uses ML-DSA-65 PoP)`
                  : "Connect Honeypot in header to register"}
              </span>
              <button
                type="submit"
                disabled={
                  !walletSession ||
                  !forts3Check?.ok ||
                  !effectiveCallerTag ||
                  !zkProofHex.trim() ||
                  Boolean(busy)
                }
                className="fs-btn-primary"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {busy === "Register Participant Profile"
                  ? "Confirm in Honeypot…"
                  : "Register Profile via Honeypot"}
              </button>
            </div>
          </div>
        </form>

        {/* Sound Reputation Model Explainer + Optional FRC-135 Alias Link */}
        <div className="space-y-4 lg:col-span-5">
          <div className="fs-card overflow-hidden">
            <div className="fs-card-header">
              <h3 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                Three-Dimensional Reputation Model
              </h3>
              <span className="font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                FIP-116 v0.9.5
              </span>
            </div>
            <div className="divide-y divide-[#F0F1F3] text-[12.5px] text-[#4B5563] dark:divide-[#1E222A] dark:text-[#9CA3AF]">
              <div className="p-3.5">
                <div className="font-semibold text-[#111113] dark:text-white">
                  1. Validator Governance Standing (R_val ≤ 10,000 bps)
                </div>
                <p className="mt-1 leading-relaxed">
                  Acts strictly as an attenuation factor (≤ 1.0×) over verified storage units with{" "}
                  <strong>deterministic per-voter history</strong> (G2) and O(20) water-filling
                  concentration caps. Decays linearly after 90 days of inactivity.
                </p>
              </div>
              <div className="p-3.5">
                <div className="font-semibold text-[#111113] dark:text-white">
                  2. Grantee Delivery Reputation (R_grant, 0 Voting Power)
                </div>
                <p className="mt-1 leading-relaxed">
                  Accrues proportionally on delivered milestones (≥ 100 FORT cumulative floor,
                  capped per grant under P2-3); slashed asymmetrically on proven fraud.
                </p>
              </div>
              <div className="p-3.5">
                <div className="font-semibold text-[#111113] dark:text-white">
                  3. Domain Reviewer Standing (R_rev ≥ 5,000 bps)
                </div>
                <p className="mt-1 leading-relaxed">
                  Enables milestone attestation with mandatory on-chain conflict-of-interest recusal
                  and fresh Cycle 1 reviewers on challenged milestones (G4).
                </p>
              </div>
            </div>
          </div>

          {snapshot.aliasRegistry && (
            <form onSubmit={handleLinkAlias} className="fs-card overflow-hidden">
              <div className="fs-card-header">
                <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-[#111113] dark:text-white">
                  <Link2 className="h-3.5 w-3.5 text-[#4E2A9E] dark:text-[#C4B5FD]" />
                  Link FRC-135 Alias (P2-2)
                </h3>
                <span className="font-mono text-[10.5px] text-[#71717A]">
                  {shortHex(snapshot.aliasRegistry, 10, 6)}
                </span>
              </div>
              <div className="space-y-2.5 p-3.5">
                <div>
                  <label className="fs-label mb-1 block">Alias Short Address (bytes32 / fort1…)</label>
                  <input
                    value={aliasShortAddr}
                    onChange={(e) => setAliasShortAddr(e.target.value)}
                    placeholder="0x... or fort1..."
                    className="fs-input font-mono text-[11.5px]"
                    required
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    value={aliasPkHex}
                    onChange={(e) => setAliasPkHex(e.target.value)}
                    placeholder="Optional ML-DSA pk hex"
                    className="fs-input font-mono text-[11px]"
                  />
                  <input
                    value={aliasSigHex}
                    onChange={(e) => setAliasSigHex(e.target.value)}
                    placeholder="Optional ML-DSA sig hex"
                    className="fs-input font-mono text-[11px]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={!walletSession || !aliasShortAddr.trim() || Boolean(busy)}
                  className="fs-btn-secondary w-full text-[12px]"
                >
                  Link Alias via Honeypot
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      {/* On-Chain Participant & Reputation Directory */}
      <div className="fs-card overflow-hidden">
        <div className="fs-card-header">
          <h2 className="flex items-center gap-2 text-[14px] font-semibold text-[#111113] dark:text-white">
            <Users className="h-4 w-4 text-[#4E2A9E] dark:text-[#C4B5FD]" />
            Registered Participants &amp; Reputation Directory ({snapshot.participants.length})
          </h2>
          <span className="font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
            Total Voting Power: {snapshot.totalActiveVotingPower.toLocaleString()}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="fs-table">
            <thead>
              <tr>
                <th>Participant / Caller Tag</th>
                <th className="text-right">R_val (Standing)</th>
                <th className="text-right">Storage Units</th>
                <th className="text-right">R_grant (Delivery)</th>
                <th className="text-right">R_rev (Reviewer)</th>
                <th className="text-right">Voting Power</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.participants.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="py-10 text-center text-[13px] text-[#71717A] dark:text-[#8B949E]"
                  >
                    No participants registered on-chain yet. Connect Honeypot and register above to
                    appear in the reputation directory.
                  </td>
                </tr>
              ) : (
                snapshot.participants.map((p) => {
                  const isAuth =
                    p.callerTag.toLowerCase() === snapshot.grantAuthority.toLowerCase();
                  return (
                    <tr
                      key={p.callerTag}
                      onClick={
                        isAuthority
                          ? () => {
                              setRepTarget(p.callerTag);
                              setRepDisclosure((d) => ({
                                ...d,
                                targetName: d.targetName || p.handle || shortHex(p.callerTag, 10, 6),
                              }));
                            }
                          : undefined
                      }
                      className={isAuthority ? "cursor-pointer" : undefined}
                      title={
                        isAuthority
                          ? "Click to load caller tag into Authority console"
                          : undefined
                      }
                    >
                      <td data-pii="true" className="ph-no-capture">
                        <div className="flex items-center gap-2 font-medium text-[#111113] dark:text-white">
                          <span>{p.handle}</span>
                          {isAuth && (
                            <span className="fs-pill-amber">
                              <Crown className="h-3 w-3" /> Initial Authority
                            </span>
                          )}
                          {p.fraudSlashed && <span className="fs-pill-red">Slashed</span>}
                        </div>
                        <div className="mt-0.5 inline-flex items-center gap-1 font-mono text-[11.5px] text-[#71717A] dark:text-[#8B949E]">
                          <span>tag40: {shortHex(p.callerTag, 14, 10)}</span>
                          <CopyButton value={p.callerTag} label="Copy caller tag40" />
                        </div>
                      </td>
                      <td className="text-right font-mono tabular-nums">
                        {(p.validatorBps / 100).toFixed(1)}%
                      </td>
                      <td className="text-right font-mono tabular-nums">{p.storageUnits}</td>
                      <td className="text-right font-mono tabular-nums">
                        {(p.granteeBps / 100).toFixed(1)}%
                      </td>
                      <td className="text-right font-mono tabular-nums">
                        {(p.reviewerBps / 100).toFixed(1)}%
                      </td>
                      <td className="text-right font-mono font-semibold tabular-nums text-[#4E2A9E] dark:text-[#C4B5FD]">
                        <div>{p.votingPower.toLocaleString()}</div>
                        {walletSession && p.storageUnits > 0 && (
                          <button
                            type="button"
                            disabled={Boolean(busy)}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              void runTx(
                                "Check Decayed Reputation",
                                encodeSyncDecayedReputationCalldata(
                                  p.callerTag,
                                  snapshot.chainId,
                                  snapshot.daoContract
                                )
                              );
                            }}
                            className="mt-1 font-sans text-[10.5px] font-medium text-[#71717A] underline hover:text-[#4E2A9E] dark:text-[#8B949E] dark:hover:text-[#C4B5FD]"
                            title="Compatibility view check (G2 deterministic history is unaffected)"
                          >
                            Check Decay
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Grexie Initial Grant Authority Console — strictly visible to authorized connected Honeypot account */}
      {isAuthority && (
        <div data-pii="true" className="ph-no-capture fs-card overflow-hidden">
          <div className="fs-card-header bg-[#FAFAF8] dark:bg-[#171A21]">
            <div className="flex items-center gap-2">
              <Crown className="h-4 w-4 text-[#D97706] dark:text-[#FBBF24]" />
              <div>
                <h2 className="text-[14px] font-semibold text-[#111113] dark:text-white">
                  Grexie Bounded Bootstrap Authority Console (
                  {snapshot.bootstrapMode && !snapshot.bootstrapRetired
                    ? "G1 Bounded Bootstrap"
                    : "Permissionless Mode"}
                  )
                </h2>
                <div className="inline-flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#71717A] dark:text-[#8B949E]">
                  <span>Authority tag40: {shortHex(snapshot.grantAuthority, 16, 10)}</span>
                  <CopyButton value={snapshot.grantAuthority} label="Copy authority tag40" />
                  {snapshot.bootstrapSunsetMs ? (
                    <span>
                      · Hard Sunset: {new Date(snapshot.bootstrapSunsetMs).toLocaleDateString()}
                    </span>
                  ) : null}
                  <span>·</span>
                  <Link to="/proposals?tab=bootstrap" className="fs-link font-sans font-semibold">
                    View Scheduled Actions ({snapshot.bootstrapActionCount ?? 0}) →
                  </Link>
                </div>
              </div>
            </div>
            {snapshot.bootstrapMode && !snapshot.bootstrapRetired && (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={!walletSession || Boolean(busy)}
                  onClick={() =>
                    runTx("Enable Permissionless DAO Mode", encodeEnablePermissionlessCalldata())
                  }
                  className="fs-btn-secondary text-[12px]"
                >
                  Hand Over to Permissionless DAO
                </button>
                <button
                  type="button"
                  disabled={!walletSession || Boolean(busy)}
                  onClick={() =>
                    runTx("Renounce Grant Authority", encodeRenounceGrantAuthorityCalldata())
                  }
                  className="fs-btn-secondary text-[12px] text-[#B91C1C] dark:text-[#FCA5A5]"
                >
                  Renounce Authority Permanently
                </button>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-5 p-4 lg:grid-cols-3">
            {/* Schedule Reputation Update (7d timelock + 4-field disclosure) */}
            <form onSubmit={handleSetReputation} className="space-y-3">
              <h3 className="text-[13px] font-semibold text-[#111113] dark:text-white">
                Schedule Reputation Update (7d Timelock)
              </h3>
              <div>
                <label className="fs-label mb-1 block">Participant tag40 (ft1…)</label>
                <input
                  value={repTarget}
                  onChange={(e) => setRepTarget(e.target.value)}
                  placeholder="ft1... (or click row above)"
                  className="fs-input font-mono text-[12px]"
                  required
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="fs-label mb-1 block">R_val bps</label>
                  <input
                    type="number"
                    min={0}
                    max={10000}
                    value={repValBps}
                    onChange={(e) => setRepValBps(Number(e.target.value))}
                    className="fs-input font-mono"
                  />
                </div>
                <div>
                  <label className="fs-label mb-1 block">Units (≤10)</label>
                  <input
                    type="number"
                    min={0}
                    max={10}
                    value={repUnits}
                    onChange={(e) => setRepUnits(Number(e.target.value))}
                    className="fs-input font-mono"
                  />
                </div>
                <div>
                  <label className="fs-label mb-1 block">R_rev bps</label>
                  <input
                    type="number"
                    min={0}
                    max={10000}
                    value={repRevBps}
                    onChange={(e) => setRepRevBps(Number(e.target.value))}
                    className="fs-input font-mono"
                  />
                </div>
              </div>
              <BootstrapDisclosureFields
                value={repDisclosure}
                onChange={setRepDisclosure}
                compact
              />
              <button
                type="submit"
                disabled={!walletSession || !repDisclosureCheck.ok || Boolean(busy)}
                className="fs-btn-primary w-full"
              >
                Schedule Set Reputation (7d Timelock)
              </button>
            </form>

            {/* Fund Ring-Fenced Pool via FIP-115 custody.accept */}
            <form onSubmit={handleFundPool} className="space-y-3">
              <h3 className="text-[13px] font-semibold text-[#111113] dark:text-white">
                Fund Ring-Fenced Pool (FIP-115 Custody)
              </h3>
              <div>
                <label className="fs-label mb-1 block">Target DAO Pool</label>
                <select
                  value={fundPoolId}
                  onChange={(e) => setFundPoolId(Number(e.target.value) as PoolId)}
                  className="fs-select w-full"
                >
                  {DAO_POOLS.map((p) => (
                    <option key={p.id} value={p.id}>
                      Pool {p.id}: {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="fs-label mb-1 block">Shielded FORT Deposit</label>
                <input
                  value={fundAmount}
                  onChange={(e) => setFundAmount(e.target.value)}
                  className="fs-input font-mono"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={!walletSession || Boolean(busy)}
                className="fs-btn-emerald w-full"
              >
                <Coins className="h-3.5 w-3.5" />
                Deposit {fundAmount || "0"} FORT via Honeypot
              </button>
            </form>

            {/* Schedule Revoke / Clawback Grant (7d timelock + 4-field disclosure + claim freeze) */}
            <div className="space-y-3">
              <h3 className="text-[13px] font-semibold text-[#111113] dark:text-white">
                Schedule Revoke &amp; Clawback (7d Timelock)
              </h3>
              <div>
                <label className="fs-label mb-1 block">Grant Proposal ID</label>
                <input
                  type="number"
                  min={1}
                  value={revokeProposalId}
                  onChange={(e) => setRevokeProposalId(e.target.value)}
                  placeholder="1"
                  className="fs-input font-mono"
                />
              </div>
              <label className="flex items-center gap-2 text-[12px] text-[#4B5563] dark:text-[#9CA3AF]">
                <input
                  type="checkbox"
                  checked={revokeFraudSlash}
                  onChange={(e) => setRevokeFraudSlash(e.target.checked)}
                />
                Permanent Fraud Slash (zeroes R_grant &amp; voting standing)
              </label>
              <BootstrapDisclosureFields
                value={revokeDisclosure}
                onChange={setRevokeDisclosure}
                compact
              />
              <button
                type="button"
                disabled={
                  !walletSession ||
                  !revokeProposalId ||
                  !revokeDisclosureCheck.ok ||
                  Boolean(busy)
                }
                onClick={() =>
                  runTx(
                    "Schedule Grant Revocation (7d Timelock)",
                    encodeRevokeGrantCalldata(
                      Number(revokeProposalId),
                      revokeFraudSlash,
                      revokeDisclosure
                    )
                  )
                }
                className="fs-btn-danger w-full"
              >
                Schedule Revoke (Freezes Claims 7d)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
