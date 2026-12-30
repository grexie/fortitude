import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CaptureResult } from "posthog-js";
import {
  initPostHog,
  resetPostHogInitForTests,
  resolvePostHogConfig,
  sanitizePostHogEvent,
  type PostHogClientLike,
} from "./posthog";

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

describe("PostHog Web Analytics & Privacy Screening", () => {
  beforeEach(() => {
    resetPostHogInitForTests();
  });

  it("stays a clean no-op when token and host are unset and warns only in DEV", () => {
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

  it("prefers runtime Solid meta tags (including ui_host) and enforces strict privacy flags", () => {
    const init = vi.fn();
    const client: PostHogClientLike = { init };
    const doc = makeMockDoc({
      "posthog-token": "runtime-token-1",
      "posthog-host": "https://proxy.example.invalid",
      "posthog-ui-host": "https://ui.example.invalid",
    });

    const started = initPostHog({
      env: {
        VITE_POSTHOG_PROJECT_TOKEN: "build-token-2",
        VITE_POSTHOG_HOST: "https://build.analytics.invalid",
        VITE_POSTHOG_UI_HOST: "https://build-ui.invalid",
        DEV: false,
      },
      doc,
      client,
    });

    expect(started).toBe(true);
    expect(init).toHaveBeenCalledTimes(1);
    expect(init).toHaveBeenCalledWith("runtime-token-1", {
      api_host: "https://proxy.example.invalid",
      ui_host: "https://ui.example.invalid",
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

    // Idempotent once initialized
    expect(
      initPostHog({
        env: { VITE_POSTHOG_PROJECT_TOKEN: "other", VITE_POSTHOG_HOST: "https://other.invalid" },
        doc: null,
        client,
      }),
    ).toBe(false);
    expect(init).toHaveBeenCalledTimes(1);
  });

  it("falls back to VITE_POSTHOG_* build env vars when meta tags are absent", () => {
    const init = vi.fn();
    const client: PostHogClientLike = { init };

    const started = initPostHog({
      env: {
        VITE_POSTHOG_PROJECT_TOKEN: "vite-token-3",
        VITE_POSTHOG_HOST: "https://vite.analytics.invalid",
        VITE_POSTHOG_UI_HOST: "https://vite-ui.invalid",
        DEV: false,
      },
      doc: makeMockDoc({}),
      client,
    });

    expect(started).toBe(true);
    expect(init).toHaveBeenCalledWith(
      "vite-token-3",
      expect.objectContaining({
        api_host: "https://vite.analytics.invalid",
        ui_host: "https://vite-ui.invalid",
        disable_session_recording: true,
        disable_surveys: true,
        mask_all_text: true,
        mask_all_element_attributes: true,
        mask_personal_data_properties: true,
      }),
    );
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
});
