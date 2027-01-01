import posthog, { type CaptureResult, type CapturedNetworkRequest } from "posthog-js";
import {
  REDACTED,
  redactSensitiveText,
  sanitizePathnameValue,
  sanitizeUrlString,
} from "./redact";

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
  "$session_entry_pathname",
  "$prev_pageview_pathname",
  "pathname",
]);

const PRESERVED_SYSTEM_KEYS = new Set([
  "$lib",
  "$lib_version",
  "$browser",
  "$browser_version",
  "$os",
  "$os_version",
  "$raw_user_agent",
  "$session_id",
  "$window_id",
  "$device_id",
  "distinct_id",
  "$insert_id",
  "$host",
  "$session_entry_host",
]);

const SESSION_REPLAY_BLOCK_SELECTOR =
  '.ph-no-capture, [data-ph-no-capture], [data-pii], input[type="file"], canvas[data-qr], [data-qr]';
const SESSION_REPLAY_MASK_TEXT_SELECTOR = "*";

let analyticsInitialized = false;
let activeProjectToken: string | null = null;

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

  const token =
    readMetaContent(doc, "posthog-token") || (env.VITE_POSTHOG_PROJECT_TOKEN ?? "").trim();
  const host = readMetaContent(doc, "posthog-host") || (env.VITE_POSTHOG_HOST ?? "").trim();
  const uiHost =
    readMetaContent(doc, "posthog-ui-host") || (env.VITE_POSTHOG_UI_HOST ?? "").trim();

  if (!token || !host) {
    return null;
  }
  return uiHost ? { token, host, uiHost } : { token, host };
}

export { redactSensitiveText as scrubSensitiveText, sanitizePath, sanitizeUrlString } from "./redact";

export function sanitizeReplayAttribute(name: string, value: string): string {
  const lowName = name.trim().toLowerCase();
  const trimmed = value.trim();
  if (
    lowName === "href" ||
    lowName === "src" ||
    lowName === "action" ||
    lowName === "formaction" ||
    lowName === "data-href" ||
    /^https?:\/\//i.test(trimmed)
  ) {
    if (/^https?:\/\//i.test(trimmed)) {
      return sanitizeUrlString(trimmed, true);
    }
    if (trimmed.startsWith("/")) {
      return sanitizePathnameValue(trimmed);
    }
  }
  if (
    lowName === "data-pii" ||
    lowName === "data-address" ||
    lowName === "data-tag"
  ) {
    return REDACTED;
  }
  return redactSensitiveText(value);
}

export function sanitizeCapturedNetworkRequest(
  data: CapturedNetworkRequest,
): CapturedNetworkRequest | null | undefined {
  if (!data) return data;
  const cleanName =
    typeof data.name === "string"
      ? /^https?:\/\//i.test(data.name.trim())
        ? sanitizeUrlString(data.name.trim(), true)
        : data.name.startsWith("/")
          ? sanitizePathnameValue(data.name)
          : redactSensitiveText(data.name)
      : data.name;

  const clean: CapturedNetworkRequest = {
    ...data,
    name: cleanName,
  };
  delete clean.requestHeaders;
  delete clean.responseHeaders;
  delete clean.requestBody;
  delete clean.responseBody;
  return clean;
}

function sanitizeValue(key: string, val: unknown, depth: number): unknown {
  if (depth > 8 || val == null) {
    return val;
  }
  if (typeof val === "string") {
    if (URL_PROPERTY_KEYS.has(key) || /^https?:\/\//i.test(val.trim())) {
      return sanitizeUrlString(val.trim(), true);
    }
    if (PATH_PROPERTY_KEYS.has(key)) {
      return sanitizePathnameValue(val);
    }
    return redactSensitiveText(val);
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

export function sanitizePostHogEvent(
  event: CaptureResult,
  configuredToken?: string,
): CaptureResult | null {
  if (!event) return null;
  const expectedToken = configuredToken ?? activeProjectToken;
  const next: CaptureResult = { ...event };
  if (next.properties && typeof next.properties === "object") {
    const cleanProps: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(next.properties)) {
      if (
        k === "token" &&
        typeof v === "string" &&
        (expectedToken ? v === expectedToken : /^phc_[A-Za-z0-9_-]{12,}$/.test(v))
      ) {
        cleanProps[k] = v;
        continue;
      }
      if (PRESERVED_SYSTEM_KEYS.has(k) && typeof v === "string") {
        cleanProps[k] = v;
        continue;
      }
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

  const client = options.client ?? posthog;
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

  activeProjectToken = config.token;
  // `[WALLET-003]` `[PRIVACY-001]` Session replay, console log recording, and remote PostHog
  // external script loading are strictly disabled; `window.__grexieSupportReplay` is removed.
  const sessionRecordingConfig = {
    maskAllInputs: true,
    blockSelector: SESSION_REPLAY_BLOCK_SELECTOR,
    maskTextSelector: SESSION_REPLAY_MASK_TEXT_SELECTOR,
    recordHeaders: false,
    recordBody: false,
    recordCrossOriginIframes: false,
    recordConsoleLogs: false,
    maskCapturedNetworkRequestFn: (data: CapturedNetworkRequest) =>
      sanitizeCapturedNetworkRequest(data),
    maskTextFn: (text: string) => redactSensitiveText(text),
    maskAttributeFn: (name: string, value: string) => sanitizeReplayAttribute(name, value),
  };
  client.init(config.token, {
    api_host: config.host,
    ...(config.uiHost ? { ui_host: config.uiHost } : {}),
    defaults: "2026-08-30",
    disable_session_recording: true,
    disable_external_dependency_loading: true,
    enable_recording_console_log: false,
    session_recording: sessionRecordingConfig as NonNullable<
      Parameters<typeof posthog.init>[1]
    >["session_recording"],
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
  activeProjectToken = null;
}
