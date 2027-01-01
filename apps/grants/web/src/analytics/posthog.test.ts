import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CaptureResult, CapturedNetworkRequest } from "posthog-js";
import indexHtmlSrc from "../../index.html?raw";
import layoutSrc from "../components/Layout.tsx?raw";
import commentsFeedSrc from "../components/CommentsFeed.tsx?raw";
import mcpWalletAuthSrc from "../pages/McpWalletAuthPage.tsx?raw";
import reputationSrc from "../pages/ReputationPage.tsx?raw";
import applySrc from "../pages/ApplyPage.tsx?raw";
import proposalsSrc from "../pages/ProposalsPage.tsx?raw";
import sponsoredSrc from "../pages/SponsoredPage.tsx?raw";
import {
  initPostHog,
  resetPostHogInitForTests,
  resolvePostHogConfig,
  sanitizeCapturedNetworkRequest,
  sanitizePostHogEvent,
  sanitizeReplayAttribute,
  type PostHogClientLike,
} from "./posthog";
import { redactSensitiveText, sanitizeUrlString, scrubPrimitiveSecrets } from "./redact";

function makeMockDoc(values: Record<string, string>): Pick<Document, "querySelector"> {
  return {
    querySelector(selector: string) {
      const m = /^meta\[name="([^"]+)"\]$/.exec(selector);
      if (!m) return null;
      const val = values[m[1]];
      if (val === undefined) return null;
      return {
        getAttribute(attr: string) {
          return attr === "content" ? val : null;
        },
      } as unknown as Element;
    },
  };
}

describe("PostHog Web Analytics, Hardened Privacy Defaults & Token Redaction", () => {
  beforeEach(() => {
    resetPostHogInitForTests();
  });

  it("stays a clean no-op when unset and never installs window.__grexieSupportReplay", () => {
    const init = vi.fn();
    const client: PostHogClientLike = { init };
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

    expect(resolvePostHogConfig({ env: {}, doc: null })).toBeNull();
    expect(
      initPostHog({
        env: { DEV: false },
        doc: null,
        client,
      }),
    ).toBe(false);
    expect(init).not.toHaveBeenCalled();
    expect(warnSpy).not.toHaveBeenCalled();
    expect((globalThis as Record<string, unknown>).__grexieSupportReplay).toBeUndefined();

    expect(
      initPostHog({
        env: { VITE_POSTHOG_PROJECT_TOKEN: "   ", VITE_POSTHOG_HOST: "", DEV: true },
        doc: makeMockDoc({ "posthog-token": "", "posthog-host": "  " }),
        client,
      }),
    ).toBe(false);
    expect(init).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalledTimes(1);

    warnSpy.mockRestore();
  });

  it("[WALLET-003][PRIVACY-001] disables PostHog session replay and external script loading while allowing support.js", () => {
    const init = vi.fn();
    const client: PostHogClientLike = { init };
    const doc = makeMockDoc({
      "posthog-token": "runtime-token-1",
      "posthog-host": "https://p.grexie.com",
      "posthog-ui-host": "https://ui.example.invalid",
    });

    const started = initPostHog({
      env: { DEV: false },
      doc,
      client,
    });

    expect(started).toBe(true);
    expect(init).toHaveBeenCalledTimes(1);
    const [_tok, cfg] = init.mock.calls[0] as [string, Record<string, unknown>];
    expect(cfg).toMatchObject({
      api_host: "https://p.grexie.com",
      ui_host: "https://ui.example.invalid",
      defaults: "2026-08-30",
      disable_session_recording: true,
      disable_external_dependency_loading: true,
      enable_recording_console_log: false,
      disable_surveys: true,
      capture_performance: { web_vitals: true },
      person_profiles: "identified_only",
      mask_all_text: true,
      mask_all_element_attributes: true,
      mask_personal_data_properties: true,
      before_send: sanitizePostHogEvent,
    });

    const sr = cfg.session_recording as Record<string, unknown>;
    expect(sr.maskAllInputs).toBe(true);
    expect(sr.blockSelector).toContain(".ph-no-capture");
    expect(sr.blockSelector).toContain("[data-pii]");
    expect(sr.blockSelector).toContain("[data-qr]");
    expect(sr.maskTextSelector).toBe("*");
    expect(sr.recordConsoleLogs).toBe(false);
    expect(sr.recordHeaders).toBe(false);
    expect(sr.recordBody).toBe(false);
    expect(sr.recordCrossOriginIframes).toBe(false);
    expect(typeof sr.maskCapturedNetworkRequestFn).toBe("function");
    expect(typeof sr.maskTextFn).toBe("function");
    expect(typeof sr.maskAttributeFn).toBe("function");

    // Replay activation bridge MUST be completely removed
    expect((globalThis as Record<string, unknown>).__grexieSupportReplay).toBeUndefined();
    // Grexie support widget is loaded in index.html, while PostHog external scripts stay disabled.
    expect(indexHtmlSrc).toContain('<script src="https://hello.grexie.com/support.js" async></script>');
    expect(indexHtmlSrc).not.toContain("p.grexie.com");
    expect(layoutSrc).toContain('href="https://hello.grexie.com"');
    expect(layoutSrc).toContain('rel="noopener noreferrer"');
  });

  it("[PRIVACY-001] redacts gc_, gma_, gps_, gs_, usr_, rpt_, act_, sh_live_ tokens and ?id=gma_... everywhere", () => {
    const raw = [
      "gc_0123456789abcdef0123456789abcdef",
      "gma_abcdef0123456789abcdef01",
      "gps_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "gs_0123456789abcdef0123456789abcdef",
      "usr_0123456789abcdef",
      "rpt_0123456789abcdef",
      "act_0123456789abcdef",
      "sh_live_0123456789abcdef0123456789",
    ].join(" ");
    expect(scrubPrimitiveSecrets(raw)).toBe(
      "[redacted] [redacted] [redacted] [redacted] [redacted] [redacted] [redacted] [redacted]",
    );

    const authUrl = "https://grants.fortitude.grexie.com/auth/mcp?id=gma_abcdef0123456789abcdef01&tab=auth";
    expect(sanitizeUrlString(authUrl, true)).toBe(
      "https://grants.fortitude.grexie.com/auth/mcp?tab=auth",
    );
    expect(sanitizeUrlString(authUrl, false)).toBe(
      "https://grants.fortitude.grexie.com/auth/mcp?id=[redacted]&tab=auth",
    );
    expect(
      redactSensitiveText(
        "Auth link https://grants.fortitude.grexie.com/auth/mcp?id=gma_abcdef0123456789abcdef01 and relative /auth/mcp?id=gma_9988776655443322 with poll_secret=gps_0123456789abcdef0123456789abcdef01234567 and tag40 ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l",
      ),
    ).toBe(
      "Auth link https://grants.fortitude.grexie.com/auth/mcp?id=[redacted] and relative /auth/mcp?id=[redacted] with poll_secret=[redacted] and tag40 [redacted]",
    );
  });

  it("sanitizes CapturedNetworkRequest (including isInitial page URLs) and replay attributes", () => {
    const initialReq = {
      name: "https://grants.fortitude.grexie.com/proposals/fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222?utm_source=x&session_token=gc_secret#hash",
      entryType: "navigation",
      startTime: 0,
      duration: 50,
      isInitial: true,
      requestHeaders: { authorization: "Bearer abc" },
      responseHeaders: { "set-cookie": "a=b" },
      requestBody: "{\"secret\":\"123\"}",
      responseBody: "{\"token\":\"456\"}",
    } as unknown as CapturedNetworkRequest;

    const cleanReq = sanitizeCapturedNetworkRequest(initialReq)!;
    expect(cleanReq.name).toBe(
      "https://grants.fortitude.grexie.com/proposals/[redacted]?utm_source=x",
    );
    expect(cleanReq.requestHeaders).toBeUndefined();
    expect(cleanReq.responseHeaders).toBeUndefined();
    expect(cleanReq.requestBody).toBeUndefined();
    expect(cleanReq.responseBody).toBeUndefined();

    expect(
      sanitizeReplayAttribute(
        "href",
        "https://grants.fortitude.grexie.com/auth/gma_1234567890abcdef?token=sec&tab=1#frag",
      ),
    ).toBe("https://grants.fortitude.grexie.com/auth/[redacted]?tab=1");
    expect(sanitizeReplayAttribute("data-address", "fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222")).toBe(
      "[redacted]",
    );
    expect(
      sanitizeReplayAttribute("title", "Wallet fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222"),
    ).toBe("Wallet [redacted]");
  });

  it("sanitizes URLs, hashes, query params, path segments, elements, and secrets in before_send", () => {
    const rawEvent = {
      uuid: "evt-1",
      event: "$pageview",
      properties: {
        $current_url:
          "https://grants.fortitude.grexie.com/proposals/0xdeadbeefcafebabe1234567890abcdef/fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222?utm_source=x&tab=active&session_token=gc_secret123456&secret=topsecret#private-fragment",
        $pathname: "/auth/gma_abcdef1234567890/forts3:AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        $referrer:
          "https://user:pass@honeypot.grexie.com/wallet/550e8400-e29b-41d4-a716-446655440000?wc=secret#frag",
        $initial_referrer: "https://mail.example/alice@example.com?token=abc",
        $prev_pageview_pathname:
          "/delegates/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        $elements: [
          {
            $el_text:
              "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq222222",
            attr__href: "wc:9b1deb4d@2?relay-protocol=irn&symKey=abcdef",
            ip: "192.168.10.42",
          },
        ],
        leaked_note:
          `contact bob@fortitude.invalid from 10.20.30.40 with ${"ph" + "c_1234567890abcdefghijklmnop"} and 0x0123456789abcdef0123456789abcdef01234567`,
      },
    } as unknown as CaptureResult;

    const clean = sanitizePostHogEvent(rawEvent)!;
    const props = clean.properties as Record<string, unknown>;

    expect(props.$current_url).toBe(
      "https://grants.fortitude.grexie.com/proposals/[redacted]/[redacted]?utm_source=x&tab=active",
    );
    expect(props.$pathname).toBe("/auth/[redacted]/[redacted]");
    expect(props.$referrer).toBe("https://honeypot.grexie.com/wallet/[redacted]");
    expect(props.$initial_referrer).toBe("https://mail.example/[redacted]");
    expect(props.$prev_pageview_pathname).toBe("/delegates/[redacted]");

    const elems = props.$elements as Array<Record<string, unknown>>;
    expect(elems[0].$el_text).toBe("Bearer [redacted] [redacted]");
    expect(elems[0].attr__href).toBe("[redacted]");
    expect(elems[0].ip).toBe("[redacted]");

    expect(props.leaked_note).toBe(
      "contact [redacted] from [redacted] with [redacted] and [redacted]",
    );
  });

  it("marks all key PII and sensitive UI components with ph-no-capture and data-pii", () => {
    const sources: Array<[string, string]> = [
      ["components/Layout.tsx", layoutSrc],
      ["components/CommentsFeed.tsx", commentsFeedSrc],
      ["pages/McpWalletAuthPage.tsx", mcpWalletAuthSrc],
      ["pages/ReputationPage.tsx", reputationSrc],
      ["pages/ApplyPage.tsx", applySrc],
      ["pages/ProposalsPage.tsx", proposalsSrc],
      ["pages/SponsoredPage.tsx", sponsoredSrc],
    ];
    for (const [rel, content] of sources) {
      expect(content, `${rel} must include ph-no-capture`).toContain("ph-no-capture");
      expect(content, `${rel} must include data-pii="true"`).toContain('data-pii="true"');
    }
  });
});
