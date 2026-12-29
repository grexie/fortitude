import React from "react";
import { AlertTriangle, ExternalLink, X } from "lucide-react";
import { isValidFortAddress } from "../codec/fip4";

export interface PendingExternalLink {
  url: string;
  source: string;
}

/**
 * `[DAO-015]` Strictly parses an external HTTP(S) URL.
 * Rejects `javascript:`, `data:`, `file:`, userinfo credentials (`user@host`),
 * Punycode IDN labels (`xn--...`), and non-ASCII hostnames to prevent phishing/spoofing.
 */
export function parseSafeHttpUrl(raw: string): URL | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const candidate = /^www\./i.test(trimmed) ? `https://${trimmed}` : trimmed;
  try {
    const u = new URL(candidate);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.username || u.password) return null;
    if (!u.hostname || !u.hostname.includes(".")) return null;
    if (!/^[a-z0-9.-]+$/i.test(u.hostname)) return null;
    const labels = u.hostname.toLowerCase().split(".");
    if (labels.some((l) => !l || l.startsWith("xn--"))) return null;
    return u;
  } catch {
    return null;
  }
}

export interface TextLinkToken {
  type: "text" | "link" | "fort_address";
  value: string;
  href?: string;
}

const TOKEN_REGEX =
  /(?:\bhttps?:\/\/[^\s<>"'`]+|\bwww\.[^\s<>"'`]+|\bfort1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b)/gi;

function trimTrailingPunctuation(raw: string): { url: string; trailing: string } {
  let url = raw;
  let trailing = "";
  while (url.length > 0) {
    const last = url[url.length - 1];
    if (last === ")" && (url.match(/\(/g)?.length ?? 0) >= (url.match(/\)/g)?.length ?? 0)) {
      break;
    }
    if (last === "]" && (url.match(/\[/g)?.length ?? 0) >= (url.match(/\]/g)?.length ?? 0)) {
      break;
    }
    if (/[.,!?;:'")\]}>]/.test(last)) {
      trailing = last + trailing;
      url = url.slice(0, -1);
    } else {
      break;
    }
  }
  return { url, trailing };
}

export function tokenizeTextWithLinks(text: string): TextLinkToken[] {
  const tokens: TextLinkToken[] = [];
  let lastIdx = 0;
  TOKEN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_REGEX.exec(text)) !== null) {
    const start = match.index;
    const rawMatch = match[0];
    if (start > lastIdx) {
      tokens.push({ type: "text", value: text.slice(lastIdx, start) });
    }
    if (/^fort1/i.test(rawMatch)) {
      const normalized = rawMatch.toLowerCase();
      if (isValidFortAddress(normalized)) {
        tokens.push({ type: "fort_address", value: normalized });
      } else {
        tokens.push({ type: "text", value: rawMatch });
      }
    } else {
      const { url, trailing } = trimTrailingPunctuation(rawMatch);
      const parsed = parseSafeHttpUrl(url);
      if (parsed) {
        tokens.push({ type: "link", value: url, href: parsed.href });
      } else {
        tokens.push({ type: "text", value: url });
      }
      if (trailing) {
        tokens.push({ type: "text", value: trailing });
      }
    }
    lastIdx = start + rawMatch.length;
  }
  if (lastIdx < text.length) {
    tokens.push({ type: "text", value: text.slice(lastIdx) });
  }
  return tokens;
}

export const LinkifiedText: React.FC<{
  text: string;
  explorerUrl: string;
  onOpenLink: (url: string) => void;
}> = ({ text, explorerUrl, onOpenLink }) => {
  const tokens = React.useMemo(() => tokenizeTextWithLinks(text), [text]);
  const cleanExplorer = explorerUrl.replace(/\/+$/, "");
  return (
    <>
      {tokens.map((tok, i) => {
        if (tok.type === "fort_address") {
          const href = `${cleanExplorer}/address/${tok.value}`;
          return (
            <a
              key={i}
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              title={`View ${tok.value} on Fortscan`}
              className="fs-link inline-flex items-baseline gap-0.5 rounded bg-[#EAEAE6]/70 px-1 py-0.5 font-mono text-[11.5px] break-all hover:underline dark:bg-[#222733]"
            >
              <span>{tok.value}</span>
              <ExternalLink className="inline h-2.5 w-2.5 shrink-0 self-center opacity-75" />
            </a>
          );
        }
        if (tok.type === "link" && tok.href) {
          // `[DAO-015]` Render as <button type="button"> with NO `href` attribute so middle-click,
          // Cmd/Ctrl-click, and context-menu "Open in New Tab" cannot bypass the warning modal.
          return (
            <button
              key={i}
              type="button"
              onClick={() => onOpenLink(tok.href!)}
              className="fs-link inline-flex cursor-pointer items-baseline gap-0.5 border-0 bg-transparent p-0 text-left break-all underline decoration-current/40 underline-offset-2 hover:decoration-current"
            >
              <span>{tok.value}</span>
              <ExternalLink className="inline h-3 w-3 shrink-0 self-center opacity-75" />
            </button>
          );
        }
        return <React.Fragment key={i}>{tok.value}</React.Fragment>;
      })}
    </>
  );
};

export const ExternalLinkWarningModal: React.FC<{
  pending: PendingExternalLink | null;
  onClose: () => void;
}> = ({ pending, onClose }) => {
  if (!pending) return null;
  const parsed = parseSafeHttpUrl(pending.url);
  if (!parsed) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md overflow-hidden rounded-xl border border-[#E5E5E0] bg-white shadow-2xl dark:border-[#242934] dark:bg-[#13161C]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
          <div className="flex items-center gap-2 text-[14px] font-semibold text-[#92400E] dark:text-[#FBBF24]">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>Unconfirmed External Link</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close warning"
            className="rounded-md p-1 text-[#71717A] hover:bg-[#F5F5F2] hover:text-[#111113] dark:text-[#9CA3AF] dark:hover:bg-[#1D212B] dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-3.5 px-5 py-4 text-[12.5px] leading-relaxed text-[#3F3F46] dark:text-[#D4D4D8]">
          <p>
            You are about to leave <strong>Fortitude Grants</strong> to open an unconfirmed link
            from a <strong>{pending.source}</strong>.
          </p>

          <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#242934] dark:bg-[#0D0F14]">
            <div className="text-[11px] font-medium uppercase tracking-wide text-[#71717A] dark:text-[#8B949E]">
              Destination ({parsed.hostname})
            </div>
            <div className="mt-1 break-all font-mono text-[11.5px] text-[#111113] dark:text-[#EAECEF]">
              {parsed.href}
            </div>
          </div>

          <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB] px-3 py-2.5 text-[12px] text-[#92400E] dark:border-[#78350F] dark:bg-[#291E0B] dark:text-[#FCD34D]">
            This link has not been verified or endorsed. Fortitude Grants DAO and Grexie have{" "}
            <strong>no responsibility</strong> for third-party content, downloads, or security.
            Never enter your seed phrase or approve unexpected wallet requests on external sites.
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[#E5E5E0] px-5 py-3.5 dark:border-[#20242C]">
          <button type="button" onClick={onClose} className="fs-btn-secondary">
            Cancel
          </button>
          <a
            href={parsed.href}
            target="_blank"
            rel="noopener noreferrer nofollow"
            onClick={onClose}
            className="fs-btn-primary inline-flex items-center gap-1.5"
          >
            <span>Continue Anyway</span>
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>
    </div>
  );
};
