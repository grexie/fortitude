import posthog, { type CaptureResult } from "posthog-js";

export interface PostHogAnalyticsConfig {
  token: string;
  host: string;
  uiHost?: string;
}

export interface PostHogClientLike {
  init: typeof posthog.init;
}

export interface InitPostHogOptions {
  env?: Partial<
    Record<
      "VITE_POSTHOG_PROJECT_TOKEN" | "VITE_POSTHOG_HOST" | "VITE_POSTHOG_UI_HOST",
      string
    >
  > & {
    DEV?: boolean;
  };
  doc?: Pick<Document, "querySelector"> | null;
  client?: PostHogClientLike;
  force?: boolean;
}

const ALLOWED_QUERY_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "ref",
  "network",
  "tab",
  "page",
]);

const URL_PROPERTY_KEYS = new Set([
  "$current_url",
  "$referrer",
  "$initial_referrer",
  "$prev_pageview_url",
  "$last_url",
  "href",
  "attr__href",
]);

const PATH_PROPERTY_KEYS = new Set([
  "$pathname",
  "$prev_pageview_pathname",
  "pathname",
]);

const REDACTED = "[redacted]";

let analyticsInitialized = false;

function readMetaContent(
  doc: Pick<Document, "querySelector"> | null | undefined,
  name: string,
): string {
  if (!doc) return "";
  const el = doc.querySelector(`meta[name="${name}"]`);
  const val = el?.getAttribute("content");
  return typeof val === "string" ? val.trim() : "";
}

export function resolvePostHogConfig(
  options: Pick<InitPostHogOptions, "env" | "doc"> = {},
): PostHogAnalyticsConfig | null {
  const doc =
    options.doc !== undefined
      ? options.doc
      : typeof document !== "undefined"
        ? document
        : null;
  const viteEnv = (import.meta as unknown as { env?: InitPostHogOptions["env"] }).env;
  const env = options.env ?? viteEnv ?? {};

  const token = readMetaContent(doc, "posthog-token") || (env.VITE_POSTHOG_PROJECT_TOKEN ?? "").trim();
  const host = readMetaContent(doc, "posthog-host") || (env.VITE_POSTHOG_HOST ?? "").trim();
  const uiHost = readMetaContent(doc, "posthog-ui-host") || (env.VITE_POSTHOG_UI_HOST ?? "").trim();

  if (!token || !host) {
    return null;
  }
  return uiHost ? { token, host, uiHost } : { token, host };
}

export function scrubSensitiveText(input: string): string {
  let s = input;
  // Fortitude stealth addresses, L1 Bech32m addresses, 0x hashes/keys, WalletConnect URIs, PostHog tokens
  s = s.replace(/forts[123]:[A-Za-z0-9_-]{20,}/g, REDACTED);
  s = s.replace(/fort1[a-z0-9]{20,}/g, REDACTED);
  s = s.replace(/0x[0-9a-fA-F]{32,}/g, REDACTED);
  s = s.replace(/wc:[^\s"']+/g, REDACTED);
  s = s.replace(/ph[a-z]_[A-Za-z0-9_-]{20,}/g, REDACTED);
  // Bearer & JWT tokens
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, `Bearer ${REDACTED}`);
  s = s.replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, REDACTED);
  // Email addresses
  s = s.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, REDACTED);
  // IPv4 and bracketed/multi-segment IPv6 addresses
  s = s.replace(
    /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    REDACTED,
  );
  s = s.replace(/\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]/g, `[${REDACTED}]`);
  s = s.replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, REDACTED);
  return s;
}

function isSensitivePathSegment(seg: string): boolean {
  if (!seg) return false;
  if (/^0x[0-9a-fA-F]{16,}$/i.test(seg)) return true;
  if (/^fort1[a-z0-9]{20,}$/i.test(seg)) return true;
  if (/^forts[123]:[A-Za-z0-9_-]+$/i.test(seg)) return true;
  if (/^[0-9a-fA-F]{64,}$/.test(seg)) return true;
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/i.test(seg)) {
    return true;
  }
  if (/^(?:gc|gma|usr|rpt|act|sh_live)_[A-Za-z0-9_-]{8,}$/.test(seg)) return true;
  if (/^ph[a-z]_[A-Za-z0-9_-]{12,}$/.test(seg)) return true;
  return false;
}

export function sanitizePath(rawPath: string): string {
  const clean = rawPath.split("#")[0].split("?")[0];
  const parts = clean.split("/").map((seg) => {
    if (isSensitivePathSegment(seg)) {
      return REDACTED;
    }
    return scrubSensitiveText(seg);
  });
  return parts.join("/");
}

function filterSearchParams(rawQuery: string): string {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  const kept = new URLSearchParams();
  for (const [k, v] of params.entries()) {
    if (ALLOWED_QUERY_PARAMS.has(k)) {
      kept.append(k, scrubSensitiveText(v));
    }
  }
  const out = kept.toString();
  return out ? `?${out}` : "";
}

export function sanitizeUrlString(raw: string): string {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return scrubSensitiveText(raw);
    }
    u.username = "";
    u.password = "";
    u.hash = "";
    const filteredQuery = filterSearchParams(u.search);
    const cleanPath = sanitizePath(u.pathname);
    return `${u.origin}${cleanPath}${filteredQuery}`;
  } catch {
    return scrubSensitiveText(raw);
  }
}

function sanitizePathnameValue(raw: string): string {
  const noHash = raw.split("#")[0];
  const qIdx = noHash.indexOf("?");
  if (qIdx >= 0) {
    const pathPart = noHash.slice(0, qIdx);
    const queryPart = noHash.slice(qIdx + 1);
    return `${sanitizePath(pathPart)}${filterSearchParams(queryPart)}`;
  }
  return sanitizePath(noHash);
}

function sanitizeValue(key: string, val: unknown, depth: number): unknown {
  if (depth > 8 || val == null) {
    return val;
  }
  if (typeof val === "string") {
    if (URL_PROPERTY_KEYS.has(key) || /^https?:\/\//i.test(val.trim())) {
      return sanitizeUrlString(val.trim());
    }
    if (PATH_PROPERTY_KEYS.has(key)) {
      return sanitizePathnameValue(val);
    }
    return scrubSensitiveText(val);
  }
  if (Array.isArray(val)) {
    return val.map((item) => sanitizeValue(key, item, depth + 1));
  }
  if (typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[k] = sanitizeValue(k, v, depth + 1);
    }
    return out;
  }
  return val;
}

export function sanitizePostHogEvent(event: CaptureResult): CaptureResult | null {
  if (!event) return null;
  const next: CaptureResult = { ...event };
  if (next.properties && typeof next.properties === "object") {
    const cleanProps: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(next.properties)) {
      cleanProps[k] = sanitizeValue(k, v, 0);
    }
    next.properties = cleanProps;
  }
  if (next.$set && typeof next.$set === "object") {
    next.$set = sanitizeValue("$set", next.$set, 0) as Record<string, unknown>;
  }
  if (next.$set_once && typeof next.$set_once === "object") {
    next.$set_once = sanitizeValue("$set_once", next.$set_once, 0) as Record<string, unknown>;
  }
  return next;
}

export function initPostHog(options: InitPostHogOptions = {}): boolean {
  if (analyticsInitialized && !options.force) {
    return false;
  }

  const config = resolvePostHogConfig(options);
  if (!config) {
    const viteEnv = (import.meta as unknown as { env?: { DEV?: boolean } }).env;
    const isDev = options.env?.DEV ?? Boolean(viteEnv?.DEV);
    if (isDev) {
      console.warn(
        "[analytics] PostHog disabled: POSTHOG_PROJECT_TOKEN / POSTHOG_HOST not configured.",
      );
    }
    return false;
  }

  const client = options.client ?? posthog;
  client.init(config.token, {
    api_host: config.host,
    ...(config.uiHost ? { ui_host: config.uiHost } : {}),
    defaults: "2026-08-30",
    disable_session_recording: true,
    disable_surveys: true,
    capture_performance: { web_vitals: true },
    person_profiles: "identified_only",
    mask_all_text: true,
    mask_all_element_attributes: true,
    mask_personal_data_properties: true,
    before_send: sanitizePostHogEvent,
  });
  analyticsInitialized = true;
  return true;
}

export function resetPostHogInitForTests(): void {
  analyticsInitialized = false;
}
