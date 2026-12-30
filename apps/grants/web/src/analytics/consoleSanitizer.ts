import { CREDENTIAL_OBJECT_KEYS, REDACTED, redactSensitiveText } from "./redact";

const CONSOLE_WRAPPED_FLAG = Symbol.for("fortitude.grants.console_sanitized");
const MAX_SANITIZE_DEPTH = 6;
const METHODS = ["log", "info", "debug", "warn", "error"] as const;

type ConsoleLike = Pick<Console, (typeof METHODS)[number]> & {
  [CONSOLE_WRAPPED_FLAG]?: boolean;
};

function sanitizeErrorValue(
  err: Error,
  seen: WeakSet<object>,
  depth: number,
): Error {
  const cleanMsg = redactSensitiveText(err.message || "");
  const cleanErr = new Error(cleanMsg);
  cleanErr.name = err.name || "Error";
  if (typeof err.stack === "string") {
    cleanErr.stack = redactSensitiveText(err.stack);
  }
  const anyErr = err as unknown as Record<string, unknown>;
  const targetErr = cleanErr as unknown as Record<string, unknown>;
  if ("cause" in anyErr && anyErr.cause !== undefined) {
    targetErr.cause = sanitizeConsoleArg(anyErr.cause, seen, depth + 1);
  }
  for (const key of Object.keys(anyErr)) {
    if (key === "name" || key === "message" || key === "stack" || key === "cause") {
      continue;
    }
    const low = key.toLowerCase();
    targetErr[key] = CREDENTIAL_OBJECT_KEYS.has(low)
      ? REDACTED
      : sanitizeConsoleArg(anyErr[key], seen, depth + 1);
  }
  return cleanErr;
}

export function sanitizeConsoleArg(
  val: unknown,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0,
): unknown {
  if (val === null || val === undefined) return val;
  if (typeof val === "string") return redactSensitiveText(val);
  if (typeof val === "number" || typeof val === "boolean") return val;
  if (typeof val === "bigint") return val.toString();
  if (typeof val === "symbol" || typeof val === "function") return String(val);

  if (depth >= MAX_SANITIZE_DEPTH) {
    return "[max-depth]";
  }

  if (typeof val === "object") {
    if (seen.has(val)) {
      return "[circular]";
    }
    seen.add(val);

    if (val instanceof Error) {
      return sanitizeErrorValue(val, seen, depth);
    }

    if (Array.isArray(val)) {
      return val.map((item) => sanitizeConsoleArg(item, seen, depth + 1));
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const low = k.toLowerCase();
      if (CREDENTIAL_OBJECT_KEYS.has(low)) {
        out[k] = REDACTED;
      } else {
        out[k] = sanitizeConsoleArg(v, seen, depth + 1);
      }
    }
    return out;
  }

  return val;
}

export function installConsoleSanitizer(targetConsole: ConsoleLike = console): void {
  if (targetConsole[CONSOLE_WRAPPED_FLAG]) {
    return;
  }
  for (const method of METHODS) {
    const orig = targetConsole[method];
    if (typeof orig !== "function") continue;
    targetConsole[method] = ((...args: unknown[]) => {
      const sanitized = args.map((arg) => sanitizeConsoleArg(arg));
      orig.apply(targetConsole, sanitized);
    }) as ConsoleLike[typeof method];
  }
  targetConsole[CONSOLE_WRAPPED_FLAG] = true;
}

export function formatErrorDetails(err: unknown): {
  code?: string | number;
  status?: number;
  reason: string;
} {
  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    const status = typeof rec.status === "number" ? rec.status : undefined;
    const code =
      typeof rec.code === "string" || typeof rec.code === "number" ? rec.code : undefined;
    const msg =
      err instanceof Error
        ? err.message
        : typeof rec.message === "string"
          ? rec.message
          : String(err);
    return {
      ...(code !== undefined ? { code } : {}),
      ...(status !== undefined ? { status } : {}),
      reason: redactSensitiveText(msg),
    };
  }
  return { reason: redactSensitiveText(String(err)) };
}
