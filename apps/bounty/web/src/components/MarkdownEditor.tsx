import React, { useMemo, useRef, useState } from "react";
import {
  Bold,
  Code,
  FileCode2,
  Heading2,
  Italic,
  Link2,
  List,
  ListOrdered,
  Quote,
} from "lucide-react";

interface MarkdownEditorProps {
  value: string;
  onChange: (next: string) => void;
  maxBytes: number;
  placeholder?: string;
}

function isSafeHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Pure-React inline Markdown renderer (escaped React elements only, no raw HTML injection).
 * Supports inline code, **bold**, *italic*, and https://-only [text](url) links.
 */
function renderInline(text: string, keyPrefix: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  const tokenRe =
    /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[[^\]\n]+\]\(([^)\s]+)\))/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      out.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const k = `${keyPrefix}-${idx++}`;

    if (token.startsWith("`") && token.endsWith("`")) {
      out.push(
        <code
          key={k}
          className="rounded bg-[#ECECE7] px-1 py-0.5 font-mono text-[12px] text-[#111113] dark:bg-[#1E2129] dark:text-[#EAECEF]"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      out.push(
        <strong key={k} className="font-semibold text-[#111113] dark:text-white">
          {token.slice(2, -2)}
        </strong>
      );
    } else if (token.startsWith("*") && token.endsWith("*")) {
      out.push(
        <em key={k} className="italic">
          {token.slice(1, -1)}
        </em>
      );
    } else if (token.startsWith("[")) {
      const splitAt = token.indexOf("](");
      const label = token.slice(1, splitAt);
      const href = token.slice(splitAt + 2, -1);
      if (isSafeHttpsUrl(href)) {
        out.push(
          <a
            key={k}
            href={href.trim()}
            target="_blank"
            rel="noopener noreferrer"
            className="fs-link underline"
          >
            {label}
          </a>
        );
      } else {
        out.push(token);
      }
    } else {
      out.push(token);
    }
    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    out.push(text.slice(lastIndex));
  }
  return out;
}

/**
 * Pure-React block Markdown preview (escaped React elements only, no raw HTML injection).
 * Supports headings, fenced code blocks, blockquotes, unordered/ordered lists, horizontal rules, and paragraphs.
 */
function renderMarkdownBlocks(src: string): React.ReactNode[] {
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  const blocks: React.ReactNode[] = [];
  let i = 0;
  let blockKey = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === "") {
      i++;
      continue;
    }

    // Fenced code block
    if (line.trimStart().startsWith("```")) {
      const fenceLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        fenceLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre
          key={`b-${blockKey++}`}
          className="overflow-x-auto rounded-lg border border-[#E5E5E0] bg-[#F4F4F0] p-3 font-mono text-[12px] leading-relaxed text-[#111113] dark:border-[#262932] dark:bg-[#0C0D10] dark:text-[#EAECEF]"
        >
          <code>{fenceLines.join("\n")}</code>
        </pre>
      );
      continue;
    }

    // Horizontal rule
    if (/^\s*(?:---|\*\*\*|___)\s*$/.test(line)) {
      blocks.push(
        <hr
          key={`b-${blockKey++}`}
          className="my-2 border-t border-[#E5E5E0] dark:border-[#262932]"
        />
      );
      i++;
      continue;
    }

    // Headings (# .. ######)
    const hMatch = /^(#{1,6})\s+(.*)$/.exec(line);
    if (hMatch) {
      const level = hMatch[1].length;
      const text = hMatch[2].trim();
      const k = `b-${blockKey++}`;
      const cls =
        level === 1
          ? "text-[18px] font-bold text-[#111113] dark:text-white"
          : level === 2
            ? "text-[16px] font-bold text-[#111113] dark:text-white"
            : "text-[14px] font-semibold text-[#111113] dark:text-white";
      blocks.push(
        <div key={k} className={cls}>
          {renderInline(text, k)}
        </div>
      );
      i++;
      continue;
    }

    // Blockquote
    if (/^\s*>\s?/.test(line)) {
      const qLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        qLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <blockquote
          key={k}
          className="border-l-2 border-[#4E2A9E] pl-3 text-[13px] text-[#52525B] dark:border-[#A78BFA] dark:text-[#A1A1AA]"
        >
          {qLines.map((ql, qi) => (
            <p key={`${k}-${qi}`} className="leading-relaxed">
              {renderInline(ql, `${k}-${qi}`)}
            </p>
          ))}
        </blockquote>
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ""));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <ul
          key={k}
          className="list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-[#27272A] dark:text-[#D4D4D8]"
        >
          {items.map((it, ii) => (
            <li key={`${k}-${ii}`}>{renderInline(it, `${k}-${ii}`)}</li>
          ))}
        </ul>
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <ol
          key={k}
          className="list-decimal space-y-1 pl-5 text-[13px] leading-relaxed text-[#27272A] dark:text-[#D4D4D8]"
        >
          {items.map((it, ii) => (
            <li key={`${k}-${ii}`}>{renderInline(it, `${k}-${ii}`)}</li>
          ))}
        </ol>
      );
      continue;
    }

    // Paragraph (coalesce consecutive plain lines)
    const pLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trimStart().startsWith("```") &&
      !/^(#{1,6})\s+/.test(lines[i]) &&
      !/^\s*>\s?/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^\s*(?:---|\*\*\*|___)\s*$/.test(lines[i])
    ) {
      pLines.push(lines[i]);
      i++;
    }
    const k = `b-${blockKey++}`;
    blocks.push(
      <p key={k} className="text-[13px] leading-relaxed text-[#27272A] dark:text-[#D4D4D8]">
        {renderInline(pLines.join(" "), k)}
      </p>
    );
  }

  return blocks;
}

export const MarkdownEditor: React.FC<MarkdownEditorProps> = ({
  value,
  onChange,
  maxBytes,
  placeholder = "Describe the root cause, impact, and steps to reproduce.",
}) => {
  const [mode, setMode] = useState<"write" | "preview">("write");
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const byteLen = useMemo(() => new TextEncoder().encode(value).length, [value]);
  const overLimit = byteLen > maxBytes;

  const applyWrap = (prefix: string, suffix: string, fallback: string) => {
    const el = textareaRef.current;
    if (!el) {
      onChange(`${value}${prefix}${fallback}${suffix}`);
      return;
    }
    const start = el.selectionStart ?? value.length;
    const end = el.selectionEnd ?? value.length;
    const selected = value.slice(start, end) || fallback;
    const next = `${value.slice(0, start)}${prefix}${selected}${suffix}${value.slice(end)}`;
    onChange(next);
    const selStart = start + prefix.length;
    const selEnd = selStart + selected.length;
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(selStart, selEnd);
    });
  };

  const applyLinePrefix = (prefix: string, fallback: string) => {
    const el = textareaRef.current;
    if (!el) {
      const sep = value.length > 0 && !value.endsWith("\n") ? "\n" : "";
      onChange(`${value}${sep}${prefix}${fallback}`);
      return;
    }
    const start = el.selectionStart ?? value.length;
    const end = el.selectionEnd ?? value.length;
    const selected = value.slice(start, end);
    const prefixed = selected
      ? selected
          .split("\n")
          .map((l) => `${prefix}${l}`)
          .join("\n")
      : `${prefix}${fallback}`;
    const needsLeadingNewline = start > 0 && value[start - 1] !== "\n";
    const lead = needsLeadingNewline ? "\n" : "";
    const next = `${value.slice(0, start)}${lead}${prefixed}${value.slice(end)}`;
    onChange(next);
    const cursorPos = start + lead.length + prefixed.length;
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(cursorPos, cursorPos);
    });
  };

  const toolbarActions = [
    {
      label: "Bold",
      icon: Bold,
      onClick: () => applyWrap("**", "**", "bold text"),
    },
    {
      label: "Italic",
      icon: Italic,
      onClick: () => applyWrap("*", "*", "italic text"),
    },
    {
      label: "Heading",
      icon: Heading2,
      onClick: () => applyLinePrefix("## ", "Section heading"),
    },
    {
      label: "Inline code",
      icon: Code,
      onClick: () => applyWrap("`", "`", "code"),
    },
    {
      label: "Code block",
      icon: FileCode2,
      onClick: () => applyWrap("\n```\n", "\n```\n", "// proof of concept"),
    },
    {
      label: "Bullet list",
      icon: List,
      onClick: () => applyLinePrefix("- ", "Item"),
    },
    {
      label: "Numbered list",
      icon: ListOrdered,
      onClick: () => applyLinePrefix("1. ", "Step"),
    },
    {
      label: "Quote",
      icon: Quote,
      onClick: () => applyLinePrefix("> ", "Quoted note"),
    },
    {
      label: "Link",
      icon: Link2,
      onClick: () => applyWrap("[", "](https://github.com/grexie/fortitude)", "link text"),
    },
  ];

  const previewNodes = useMemo(
    () => (mode === "preview" ? renderMarkdownBlocks(value) : null),
    [mode, value]
  );

  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <label className="fs-label">Finding and reproduction steps</label>
        <div className="flex items-center gap-2 text-[11.5px]">
          <span className="text-[#71717A]">Max 128 KB, Markdown supported</span>
          <span
            className={`font-mono ${
              overLimit ? "font-semibold text-[#991B1B] dark:text-[#FCA5A5]" : "text-[#71717A]"
            }`}
          >
            {byteLen.toLocaleString()} / {maxBytes.toLocaleString()} B
          </span>
        </div>
      </div>

      <div className="ph-no-capture overflow-hidden rounded-lg border border-[#D4D4CE] bg-white dark:border-[#2E323D] dark:bg-[#101216]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5E5E0] bg-[#FAFAF8] px-2.5 py-1.5 dark:border-[#262932] dark:bg-[#15171C]">
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setMode("write")}
              className={`rounded px-2.5 py-1 text-[12px] font-medium transition-colors ${
                mode === "write"
                  ? "bg-white text-[#111113] shadow-xs dark:bg-[#232732] dark:text-white"
                  : "text-[#71717A] hover:text-[#111113] dark:hover:text-white"
              }`}
            >
              Write
            </button>
            <button
              type="button"
              onClick={() => setMode("preview")}
              className={`rounded px-2.5 py-1 text-[12px] font-medium transition-colors ${
                mode === "preview"
                  ? "bg-white text-[#111113] shadow-xs dark:bg-[#232732] dark:text-white"
                  : "text-[#71717A] hover:text-[#111113] dark:hover:text-white"
              }`}
            >
              Preview
            </button>
          </div>

          {mode === "write" && (
            <div className="flex flex-wrap items-center gap-0.5" role="toolbar" aria-label="Markdown formatting">
              {toolbarActions.map((act) => {
                const Icon = act.icon;
                return (
                  <button
                    key={act.label}
                    type="button"
                    title={act.label}
                    aria-label={act.label}
                    onClick={act.onClick}
                    className="flex h-7 w-7 items-center justify-center rounded text-[#52525B] hover:bg-[#ECECE7] hover:text-[#111113] dark:text-[#A1A1AA] dark:hover:bg-[#262932] dark:hover:text-white"
                  >
                    <Icon className="h-3.5 w-3.5" />
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {mode === "write" ? (
          <textarea
            ref={textareaRef}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            rows={12}
            required
            placeholder={placeholder}
            className="ph-no-capture block w-full resize-y border-0 bg-transparent p-3 font-mono text-[12.5px] leading-relaxed text-[#111113] outline-none placeholder:text-[#9CA3AF] dark:text-[#EAECEF]"
          />
        ) : (
          <div className="ph-no-capture min-h-[260px] space-y-2.5 p-3.5">
            {value.trim() ? (
              previewNodes
            ) : (
              <p className="text-[12.5px] text-[#71717A]">Nothing to preview yet.</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
