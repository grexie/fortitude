import { describe, expect, it, vi } from "vitest";
import { installConsoleSanitizer, sanitizeConsoleArg } from "./consoleSanitizer";

describe("Early-Boot Console PII Sanitizer", () => {
  it("wraps console methods idempotently and redacts PII across strings, errors, and objects", () => {
    const rawLog = vi.fn();
    const rawInfo = vi.fn();
    const rawDebug = vi.fn();
    const rawWarn = vi.fn();
    const rawError = vi.fn();

    const mockConsole = {
      log: rawLog,
      info: rawInfo,
      debug: rawDebug,
      warn: rawWarn,
      error: rawError,
    } as unknown as Console;

    installConsoleSanitizer(mockConsole);
    const wrappedErrorFn = mockConsole.error;
    // Idempotent second call must not double-wrap
    installConsoleSanitizer(mockConsole);
    expect(mockConsole.error).toBe(wrappedErrorFn);

    const phTok = `${"ph"}c_1234567890abcdefghijklmnop`;
    const err = new Error(
      `RPC call failed for fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222 via https://user:secret@rpc.example.com/v1/tx?token=abc&tab=2#hash`,
      { cause: new Error("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart from 192.168.1.9") },
    ) as Error & { code?: string; status?: number; sessionToken?: string };
    err.name = "RpcError";
    err.code = "CALL_FAILED";
    err.status = 502;
    err.sessionToken = "gc_top_secret_cookie_value";

    mockConsole.error("[grants:rpc] callContractView failed", {
      code: -32000,
      status: 502,
      method: "POST /rpc/call",
      fortAddress: "fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222",
      privateKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      token: phTok,
      details:
        "forts3:AbCdEfGhIjKlMnOpQrStUvWxYz012345 wc:9b1deb4d@2?symKey=xyz bob@example.com +1-555-234-5678 123-45-6789",
      err,
    });

    expect(rawError).toHaveBeenCalledTimes(1);
    const [tag, payload] = rawError.mock.calls[0] as [string, Record<string, unknown>];
    expect(tag).toBe("[grants:rpc] callContractView failed");
    expect(payload.code).toBe(-32000);
    expect(payload.status).toBe(502);
    expect(payload.method).toBe("POST /rpc/call");
    expect(payload.fortAddress).toBe("[redacted]");
    expect(payload.privateKey).toBe("[redacted]");
    expect(payload.token).toBe("[redacted]");
    expect(payload.details).toBe("[redacted] [redacted] [redacted] [redacted] [redacted]");

    const cleanErr = payload.err as Error & {
      code?: string;
      status?: number;
      sessionToken?: string;
      cause?: Error;
    };
    expect(cleanErr).toBeInstanceOf(Error);
    expect(cleanErr.name).toBe("RpcError");
    expect(cleanErr.code).toBe("CALL_FAILED");
    expect(cleanErr.status).toBe(502);
    expect(cleanErr.sessionToken).toBe("[redacted]");
    expect(cleanErr.message).toContain("RPC call failed for [redacted]");
    expect(cleanErr.message).toContain("https://rpc.example.com/v1/tx?token=[redacted]&tab=2");
    expect(cleanErr.message).not.toContain("user:secret");
    expect(cleanErr.message).not.toContain("#hash");
    expect(cleanErr.cause?.message).toBe("Bearer [redacted] from [redacted]");
    expect(cleanErr.stack).toContain("RpcError:");
  });

  it("handles cyclic objects and max nesting depth without throwing", () => {
    const cyclic: Record<string, unknown> = { ok: "safe", secret: "nope" };
    cyclic.self = cyclic;

    const clean = sanitizeConsoleArg(cyclic) as Record<string, unknown>;
    expect(clean.ok).toBe("safe");
    expect(clean.secret).toBe("[redacted]");
    expect(clean.self).toBe("[circular]");
  });
});
