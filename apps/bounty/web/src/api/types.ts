export type BountyPhase = "pre-mainnet" | "mainnet" | "maranaia";

export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface PqTriagePublicKey {
  kid: string;
  status: "active" | "retired";
  suite: string;
  mlkem1024_ek_hex: string;
  x25519_pk_hex: string;
  fingerprint: string;
  created_at: string;
  retired_at?: string | null;
}

export interface BackendSigningPublicKey {
  kid: string;
  status: "active" | "retired";
  alg: string;
  pubkey_hex: string;
  fingerprint: string;
  created_at: string;
  retired_at?: string | null;
}

export interface KeyRotationAttestation {
  statement: string;
  from_kid: string;
  from_fingerprint: string;
  to_kid: string;
  to_fingerprint: string;
  from_key_signature_hex: string;
  to_key_countersignature_hex: string;
}

export interface WellKnownBountyKeys {
  keys_document: {
    schema: string;
    domain: string;
    unified_across: string[];
    triage_encryption: {
      active: PqTriagePublicKey;
      keys: PqTriagePublicKey[];
      suite: string;
      kdf: string;
      aead: string;
      plaintext_uploads_accepted: boolean;
    };
    pgp: {
      enabled: boolean;
      fingerprint: string | null;
      public_key_armor: string | null;
    };
    backend_signing: {
      active: BackendSigningPublicKey;
      keys: BackendSigningPublicKey[];
      rotation_attestations: KeyRotationAttestation[];
    };
  };
  canonical_document: string;
  signature: {
    alg: string;
    kid: string;
    fingerprint: string;
    domain: string;
    pubkey_hex: string;
    signature_hex: string;
  };
}

export interface PqEnvelope {
  version: "fort-bounty-pq-v1";
  kid: string;
  mlkem_ct_hex: string;
  x25519_epk_hex: string;
  nonce_hex: string;
  ciphertext_b64: string;
}

export interface BucketTelemetry {
  genesis_fort: number;
  year1_with_vesting_fort?: number;
  dao_topups_fort: number;
  voluntary_topups_fort?: number;
  voluntary_and_permissionless_topups_fort?: number;
  total_funded_fort: number;
  reserved_rewards_fort: number;
  reserved_tips_fort: number;
  available_unreserved_fort: number;
}

export interface PoolTelemetry {
  phase?: string;
  chain_id?: number;
  live_rpc: boolean;
  total_bucket_fort: number;
  reserved_pending_fort: number;
  paid_fort: number;
  available_fort: number;
  pre_mainnet_bucket: BucketTelemetry;
  post_mainnet_bucket: BucketTelemetry;
}

export interface ProgramConfig {
  domain: string;
  version: string;
  fip: string;
  phase: BountyPhase;
  chain_binding: number;
  bounty_contract_4134: string | null;
  bounty_contract_4314: string | null;
  pool3_funding: {
    pool3_total_fort: number;
    grants_dao_audits_pct: number;
    grants_dao_audits_total_fort: number;
    grants_dao_audits_genesis_fort: number;
    grants_dao_audits_annual_fort: number;
    bug_bounty_pct: number;
    bug_bounty_total_fort: number;
    bug_bounty_genesis_fort: number;
    bug_bounty_annual_fort: number;
    pre_mainnet_bucket_fort: number;
    post_mainnet_genesis_bucket_fort: number;
    post_mainnet_year1_fort: number;
    cumulative_year1_fort: number;
  };
  reward_bands: {
    pre_mainnet: Record<SeverityLevel, [number, number]>;
    mainnet: Record<SeverityLevel, [number, number]>;
  };
  rate_limits: {
    zero_fee: boolean;
    zero_stake: boolean;
    shared_across_web_and_mcp: boolean;
    reports_per_24h: number;
    reports_per_7d: number;
    max_open_disclosures: number;
    messages_per_24h: number;
    attachments_per_24h: number;
    max_finding_bytes: number;
  };
  grexie_authority_registry: {
    "4314": string;
    "4134": string;
  };
  contributor_tips: {
    timelock_mainnet_ms: number;
    timelock_maranaia_ms: number;
    disclosure_standard: string;
    default_recipient_name: string;
  };
  pool_telemetry: PoolTelemetry;
  grants_dao_url: string;
  blocktsa_url: string;
  support_url: string;
}

export interface RateLimitUsage {
  reports_24h: { used: number; limit: number };
  reports_7d: { used: number; limit: number };
  open_disclosures: { used: number; limit: number };
  messages_24h: { used: number; limit: number };
  attachments_24h: { used: number; limit: number };
}

export interface AiAssessment {
  report_id: string;
  status: "completed" | "pending" | "unavailable";
  advisory_only: boolean;
  model_id: string;
  region: string;
  phase: string;
  assessed_at_ms: number;
  ai_summary: string | null;
  reported_severity: string | null;
  assessed_severity: string | null;
  agreement: "agrees" | "downgrade" | "upgrade" | "out_of_scope" | null;
  confidence: number | null;
  prompt_injection_suspected: boolean;
  rationale: string | null;
  verification_checks: string[];
  recommended_band_fort: [number, number] | null;
  duplicate_status: "unique" | "possible_duplicate" | "likely_duplicate" | "duplicate_with_new_impact" | null;
  duplicate_of_report_ids: string[];
  duplicate_reasoning: string | null;
  compacted_summary: string | null;
  prior_findings_compared: number;
  error: string | null;
}

/**
 * Strictly sanitized researcher projection returned ONLY to the owning authenticated
 * researcher on `GET /api/reports/:id` and Researcher MCP `bounty_get_report_status`.
 */
export interface ResearcherAiSummary {
  status: "ready" | "pending" | "unavailable";
  ai_summary: string | null;
  reported_severity: string | null;
  assessed_severity: string | null;
  agreement: "agrees" | "downgrade" | "upgrade" | "out_of_scope" | null;
  duplicate_status:
    | "unique"
    | "possible_duplicate"
    | "likely_duplicate"
    | "duplicate_with_new_impact"
    | "pending_human_review"
    | null;
  rationale: string | null;
  recommended_band_fort: [number, number] | null;
  disclaimer: string;
}

export interface ResearcherReportDetail {
  report: ReportSummary;
  anchors: Array<Record<string, unknown>>;
  ai_triage_summary: ResearcherAiSummary | null;
}

export interface ReportSummary {
  report_id: string;
  phase: string;
  chain_binding: number;
  status: string;
  encryption_format: string;
  pq_kid: string | null;
  report_commitment: string;
  content_commitment: string;
  current_payee_commitment: string;
  severity: SeverityLevel | null;
  reward_fort: number | null;
  fix_commit: string | null;
  fix_release: string | null;
  attribution_opt_in: boolean;
  attachment_count: number;
  message_count: number;
  amendment_count: number;
  submitted_at_ms: number;
  updated_at_ms: number;
  published_at_ms: number | null;
  ai_assessment?: AiAssessment | null;
}

export interface PublishedDisclosure {
  report_id: string;
  phase: string;
  chain_binding: number;
  title: string;
  summary: string;
  finding_text: string;
  severity: SeverityLevel;
  reward_fort: number;
  fix_commit: string | null;
  fix_release: string | null;
  content_commitment: string;
  report_commitment: string;
  published_at_ms: number;
  attributed: boolean;
  credit: string;
  credit_handle: string | null;
}

export interface PublicTip {
  tip_id: string;
  bucket: string;
  amount_fort: number;
  linked_report_id: string | null;
  recipient_name: string;
  attributed: boolean;
  credit_handle: string | null;
  reason: string;
  rationale_url: string;
  rationale_hash: string;
  tip_hash: string;
  timelock_ms: number;
  timelock_eta_ms: number;
  status: string;
  created_at_ms: number;
}

export interface PublicSubmissionEntry {
  sequence: number;
  report_id: string;
  report_commitment: string;
  phase: string;
  chain_binding: number;
  platform_version: string | null;
  anchor_status: "pending_anchor" | "anchored_blocktsa" | "anchored_onchain";
  anchor_root: string | null;
  blocktsa_digest: string | null;
  blocktsa_tx_hash: string | null;
  fort_anchor_tx_hash: string | null;
  onchain_tx_hash: string | null;
  onchain_chain_id: number | null;
  anchored_at_ms: number | null;
  received_at_ms: number;
  public_status:
    | "pending_review"
    | "in_progress"
    | "awaiting_disclosure"
    | "closed"
    | "withdrawn"
    | "disclosed";
  disclosed: boolean;
  // Populated ONLY when disclosed === true:
  title?: string;
  summary?: string;
  finding?: string;
  severity?: SeverityLevel;
  amount_fort?: number;
  fix_reference?: string | null;
  fix_release?: string | null;
  fix_commit?: string | null;
  recipient_name?: string;
  attributed?: boolean;
  credit_handle?: string | null;
  reason?: string;
  rationale_url?: string | null;
  rationale_hash?: string | null;
  payout_status?: "scheduled" | "queued" | "claimable" | "paid";
  published_at_ms?: number;
  // Commitment opening reveal fields (ONLY when disclosed === true):
  content_commitment?: string;
  content_salt?: string | null;
  encrypted_blob_hash?: string;
  payee_commitment?: string;
  amendment_key_hash?: string;
  salt?: string;
}

export interface PublicSubmissionsResponse {
  filter: "all" | "disclosed" | "pending";
  counts: {
    total: number;
    pending: number;
    disclosed: number;
    tips: number;
  };
  submissions: PublicSubmissionEntry[];
  tips: PublicTip[];
}

export interface AuthMeResponse {
  session: {
    session_id: string;
    account_id: string;
    role: "researcher" | "grexie_treasury_admin";
    authority_epoch: number | null;
    treasury_address: string | null;
    expires_at_ms: number;
  };
  security: {
    account_id: string;
    role: string;
    passkeys: Array<{
      credential_id: string;
      label: string;
      sign_count: number;
      backup_eligible: boolean;
      backup_state: boolean;
      created_at_ms: number;
      last_used_at_ms: number;
    }>;
    unused_recovery_codes: number;
    recovery_codes_allowed: boolean;
    pending_recovery: {
      recovery_id: string;
      initiated_at_ms: number;
      activates_at_ms: number;
      cancelled: boolean;
      completed: boolean;
    } | null;
  };
  profile: {
    handle: string | null;
    bio: string;
    links: string[];
    visible: boolean;
  } | null;
  rate_limits: RateLimitUsage | null;
  oauth_tokens: Array<{
    token_id: string;
    client_id: string;
    client_name: string;
    scopes: string[];
    created_at_ms: number;
    expires_at_ms: number;
  }>;
}
