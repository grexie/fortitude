export const REDACTED = "[redacted]";

export const ALLOWED_QUERY_PARAMS = new Set([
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

const SENSITIVE_PARAM_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "session",
  "session_token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "client_secret",
  "password",
  "passwd",
  "pass",
  "pwd",
  "auth",
  "authorization",
  "sig",
  "signature",
  "seed",
  "mnemonic",
  "private_key",
  "spend_key",
  "viewing_key",
  "cookie",
  "pepper",
  "code",
  "symkey",
  "relay-protocol",
  "wc",
  "poll_secret",
  "auth_id",
  "sponsor_auth_token",
  "session_id",
  "bearer",
]);

export const CREDENTIAL_OBJECT_KEYS = new Set([
  "password",
  "passwd",
  "pass",
  "pwd",
  "secret",
  "client_secret",
  "clientsecret",
  "poll_secret",
  "pollsecret",
  "auth_id",
  "authid",
  "sponsor_auth_token",
  "sponsorauthtoken",
  "sponsor_auth_header",
  "sponsorauthheader",
  "zkproofhex",
  "zk_proof_hex",
  "sponsorpopsighex",
  "sponsor_pop_sig_hex",
  "token",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "id_token",
  "idtoken",
  "session_token",
  "sessiontoken",
  "api_key",
  "apikey",
  "authorization",
  "auth",
  "cookie",
  "pepper",
  "private_key",
  "privatekey",
  "privhex",
  "spend_key",
  "spendkey",
  "viewing_key",
  "viewingkey",
  "seed",
  "mnemonic",
  "sig",
  "signature",
  "signature_hex",
  "signaturehex",
  "public_key_hex",
  "publickeyhex",
  "session_key_hex",
  "sessionkeyhex",
  "symkey",
  "fortaddress",
  "fort_address",
  "shieldeddisplayid",
  "wc_uri",
  "wcuri",
]);

function luhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let v = digits.charCodeAt(i) - 48;
    if (dbl) {
      v *= 2;
      if (v > 9) v -= 9;
    }
    sum += v;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function isSensitivePathSegment(seg: string): boolean {
  if (!seg) return false;
  if (/^0x[0-9a-fA-F]{16,}$/i.test(seg)) return true;
  if (/^fort1[a-z0-9]{20,}$/i.test(seg)) return true;
  if (/^ft1[a-z0-9]{62}$/i.test(seg)) return true;
  if (/^forts[123]:[A-Za-z0-9_-]+$/i.test(seg)) return true;
  if (/^[0-9a-fA-F]{64,}$/.test(seg)) return true;
  if (
    /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/i.test(
      seg,
    )
  ) {
    return true;
  }
  if (/^(?:gc|gma|gps|gs|usr|rpt|act|sh_live)_[A-Za-z0-9_-]{6,}$/.test(seg)) return true;
  if (/^ph[a-z]_[A-Za-z0-9_-]{12,}$/.test(seg)) return true;
  return false;
}

export function sanitizePath(rawPath: string): string {
  const clean = rawPath.split("#")[0].split("?")[0];
  return clean
    .split("/")
    .map((seg) => (isSensitivePathSegment(seg) ? REDACTED : scrubPrimitiveSecrets(seg)))
    .join("/");
}

function filterSearchParams(rawQuery: string, keepAllowlistOnly: boolean): string {
  if (!rawQuery) return "";
  const params = new URLSearchParams(rawQuery);
  const kept = new URLSearchParams();
  for (const [k, v] of params.entries()) {
    const low = k.trim().toLowerCase();
    if (keepAllowlistOnly) {
      if (ALLOWED_QUERY_PARAMS.has(k)) {
        kept.append(k, redactSensitiveText(v));
      }
    } else if (
      SENSITIVE_PARAM_KEYS.has(low) ||
      (low === "id" && /^gma_[A-Za-z0-9_-]+$/i.test(v.trim()))
    ) {
      kept.append(k, REDACTED);
    } else {
      kept.append(k, redactSensitiveText(v));
    }
  }
  const out = kept.toString().replace(/%5Bredacted%5D/gi, REDACTED);
  return out ? `?${out}` : "";
}

export function sanitizeUrlString(raw: string, keepAllowlistOnly = true): string {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return scrubPrimitiveSecrets(raw);
    }
    u.username = "";
    u.password = "";
    u.hash = "";
    const filteredQuery = filterSearchParams(u.search, keepAllowlistOnly);
    const cleanPath = sanitizePath(u.pathname);
    return `${u.origin}${cleanPath}${filteredQuery}`;
  } catch {
    return scrubPrimitiveSecrets(raw);
  }
}

export function sanitizePathnameValue(raw: string): string {
  const noHash = raw.split("#")[0];
  const qIdx = noHash.indexOf("?");
  if (qIdx >= 0) {
    const pathPart = noHash.slice(0, qIdx);
    const queryPart = noHash.slice(qIdx + 1);
    return `${sanitizePath(pathPart)}${filterSearchParams(queryPart, true)}`;
  }
  return sanitizePath(noHash);
}

function scrubUrlOccurrences(input: string): string {
  return input.replace(/https?:\/\/[^\s"'<>)\]}]+/gi, (match) =>
    sanitizeUrlString(match, false),
  );
}

function scrubKvPairs(input: string): string {
  const keyPat =
    "(?:sponsor_auth_token|sponsor_auth_header|session_token|access_token|refresh_token|id_token|private_key|spend_key|viewing_key|client_secret|poll_secret|authorization|api_key|apikey|auth_id|password|passwd|signature|mnemonic|secret|cookie|pepper|token|seed|sig)";
  // JSON / quoted key-value pairs and unquoted key=val / key: val pairs
  let s = input.replace(
    new RegExp(`(["']?${keyPat}["']?\\s*[:=]\\s*)(["'])((?:\\\\.|(?!\\2).)*)\\2`, "gi"),
    `$1$2${REDACTED}$2`,
  );
  s = s.replace(
    new RegExp(`(\\b${keyPat}\\s*[:=]\\s*)([^\\s,;\\&\\}\\)]+)`, "gi"),
    `$1${REDACTED}`,
  );
  // Explicitly scrub `?id=gma_...` / `&id=gma_...` even inside relative URLs or plain text
  s = s.replace(/([?&]id=)gma_[A-Za-z0-9_-]+/gi, `$1${REDACTED}`);
  return s;
}

export function scrubPrimitiveSecrets(input: string): string {
  let s = input;
  // Fortitude stealth addresses, L1 Bech32m addresses, tag40 Base36, 0x hashes/keys, WalletConnect URIs, PostHog tokens
  s = s.replace(/forts[123]:[A-Za-z0-9_-]{20,}/g, REDACTED);
  s = s.replace(/fort1[a-z0-9]{20,}/g, REDACTED);
  s = s.replace(/\bft1[a-z0-9]{62}\b/gi, REDACTED);
  s = s.replace(/0x[0-9a-fA-F]{16,}/g, REDACTED);
  s = s.replace(/wc:[^\s"',;]+/g, REDACTED);
  s = s.replace(/ph[a-z]_[A-Za-z0-9_-]{20,}/g, REDACTED);
  // `[PRIVACY-001]` Grants, MCP auth, session, user, report, action & Solid Hosted tokens
  s = s.replace(
    /(?<![A-Za-z0-9_])(?:gc|gma|gps|gs|usr|rpt|act|sh_live)_[A-Za-z0-9_-]{6,}/g,
    REDACTED,
  );
  // Standalone 64+ hex secrets
  s = s.replace(/\b[0-9a-fA-F]{64,}\b/g, REDACTED);
  // Bearer & JWT tokens
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, `Bearer ${REDACTED}`);
  s = s.replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, REDACTED);
  // Email addresses
  s = s.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, REDACTED);
  // SSNs
  s = s.replace(/\b\d{3}-\d{2}-\d{4}\b/g, REDACTED);
  // Credit cards (13-19 digits, consistent separator, Luhn valid)
  s = s.replace(/\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|\d{13,19})\b/g, (m) => {
    const digits = m.replace(/[ -]/g, "");
    return luhnCheck(digits) ? REDACTED : m;
  });
  // IPv4 & IPv6 literals
  s = s.replace(
    /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    REDACTED,
  );
  s = s.replace(/\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]/g, `[${REDACTED}]`);
  s = s.replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, REDACTED);
  // Phone numbers (international +cc ... or (NNN) NNN-NNNN or NNN-NNN-NNNN)
  s = s.replace(
    /(?:\+\d{1,3}(?:[ -.]\d{2,4}){2,4}|\(\d{3}\)\s*\d{3}[ -.]?\d{4}|\b\d{3}-\d{3}-\d{4}\b)/g,
    REDACTED,
  );
  return s;
}

export function redactSensitiveText(input: string): string {
  const step1 = scrubUrlOccurrences(input);
  const step2 = scrubKvPairs(step1);
  return scrubPrimitiveSecrets(step2);
}
