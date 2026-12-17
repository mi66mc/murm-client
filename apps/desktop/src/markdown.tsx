import React, { useState } from "react";
import { ShieldAlert, Copy, Check } from "lucide-react";
import { isSafeHttpUrl } from "./api";
import type { PublicationReference } from "./types";

const CopyUrlButton: React.FC<{ url: string }> = ({ url }) => {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="btn-inline"
      onClick={() => {
        navigator.clipboard?.writeText(url);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}
      title={url}
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}{" "}
      {copied ? "Copied" : "Copy URL"}
    </button>
  );
};

interface MarkdownRendererProps {
  source: string;
  references?: PublicationReference[];
  onSelectReference?: (refId: string) => void;
}

type Block =
  | { type: "heading"; level: number; text: string }
  | { type: "code"; lang: string; content: string }
  | { type: "math"; content: string }
  | { type: "hr" }
  | { type: "blockquote"; lines: string[] }
  | { type: "ul"; items: string[] }
  | { type: "ol"; items: string[] }
  | { type: "table"; headers: string[]; rows: string[][] }
  | { type: "paragraph"; text: string };

/**
 * Safe CommonMark + GFM subset renderer for MIP-04 publications.
 * - Zero raw HTML execution (strictly renders React nodes).
 * - Zero automatic external image/media fetches (MIP-09 privacy guarantee).
 * - Scheme-validated links (http: / https: only).
 * - Interactive [@id] / [@id, locator] inline citations linked to header.references.
 */
export const SafeMarkdown: React.FC<MarkdownRendererProps> = ({
  source,
  references = [],
  onSelectReference,
}) => {
  const refMap = React.useMemo(() => {
    const map = new Map<string, PublicationReference>();
    for (const r of references) {
      map.set(r.id, r);
    }
    return map;
  }, [references]);

  const { blocks, footnotes } = React.useMemo(() => parseBlocks(source), [source]);

  return (
    <div className="md-body">
      {blocks.map((block, idx) => renderBlock(block, idx, refMap, onSelectReference))}
      {footnotes.length > 0 && (
        <section className="md-footnotes" aria-label="Footnotes">
          <h4>Footnotes</h4>
          <ol>
            {footnotes.map((fn) => (
              <li key={fn.id} id={`fn-${fn.id}`}>
                <span className="md-fn-label">[{fn.id}]</span>{" "}
                {renderInline(fn.text, refMap, onSelectReference, `fn-${fn.id}`)}
              </li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
};

function parseBlocks(raw: string): {
  blocks: Block[];
  footnotes: Array<{ id: string; text: string }>;
} {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const blocks: Block[] = [];
  const footnotes: Array<{ id: string; text: string }> = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === "") {
      i++;
      continue;
    }

    // Footnote definition: [^id]: text
    const fnMatch = line.match(/^\[\^([A-Za-z0-9._:-]+)\]:\s*(.*)$/);
    if (fnMatch) {
      const fnId = fnMatch[1];
      const parts = [fnMatch[2]];
      i++;
      while (i < lines.length && /^( {2,}|\t)/.test(lines[i])) {
        parts.push(lines[i].trim());
        i++;
      }
      footnotes.push({ id: fnId, text: parts.join(" ") });
      continue;
    }

    // Fenced code block
    const fenceMatch = line.match(/^```([^\s`]*)\s*$/);
    if (fenceMatch) {
      const lang = fenceMatch[1] || "";
      const contentLines: string[] = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        contentLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push({ type: "code", lang, content: contentLines.join("\n") });
      continue;
    }

    // Display math block: $$ ... $$
    if (line.trim() === "$$") {
      const mathLines: string[] = [];
      i++;
      while (i < lines.length && lines[i].trim() !== "$$") {
        mathLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push({ type: "math", content: mathLines.join("\n") });
      continue;
    }
    const singleMath = line.trim().match(/^\$\$(.+)\$\$$/);
    if (singleMath) {
      blocks.push({ type: "math", content: singleMath[1].trim() });
      i++;
      continue;
    }

    // ATX Heading
    const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        text: headingMatch[2].replace(/\s+#+\s*$/, ""),
      });
      i++;
      continue;
    }

    // Horizontal rule
    if (/^\s*(?:---+|\*\*\*+|___+)\s*$/.test(line)) {
      blocks.push({ type: "hr" });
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
      blocks.push({ type: "blockquote", lines: qLines });
      continue;
    }

    // GFM Table
    if (
      line.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(lines[i + 1])
    ) {
      const headers = splitTableRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      blocks.push({ type: "table", headers, rows });
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ""));
        i++;
      }
      blocks.push({ type: "ul", items });
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      blocks.push({ type: "ol", items });
      continue;
    }

    // Paragraph
    const paraLines: string[] = [line];
    i++;
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !/^(#{1,6}\s|```|\$\$|\s*>\s?|\s*[-*+]\s+|\s*\d+\.\s+|\s*(?:---+|\*\*\*+|___+)\s*$|\[\^)/.test(
        lines[i]
      )
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push({ type: "paragraph", text: paraLines.join(" ") });
  }

  return { blocks, footnotes };
}

function splitTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((cell) => cell.trim());
}

function renderBlock(
  block: Block,
  idx: number,
  refMap: Map<string, PublicationReference>,
  onSelectReference?: (refId: string) => void
): React.ReactNode {
  switch (block.type) {
    case "heading": {
      const children = renderInline(block.text, refMap, onSelectReference, `h-${idx}`);
      if (block.level === 1) return <h1 key={idx}>{children}</h1>;
      if (block.level === 2) return <h2 key={idx}>{children}</h2>;
      if (block.level === 3) return <h3 key={idx}>{children}</h3>;
      if (block.level === 4) return <h4 key={idx}>{children}</h4>;
      if (block.level === 5) return <h5 key={idx}>{children}</h5>;
      return <h6 key={idx}>{children}</h6>;
    }
    case "code":
      return (
        <pre key={idx} className="md-code-block">
          {block.lang && <div className="md-code-lang">{block.lang}</div>}
          <code>{block.content}</code>
        </pre>
      );
    case "math":
      return (
        <div key={idx} className="md-math-block" role="math" aria-label="Math expression">
          <code>{block.content}</code>
        </div>
      );
    case "hr":
      return <hr key={idx} />;
    case "blockquote":
      return (
        <blockquote key={idx}>
          {block.lines.map((l, j) => (
            <p key={j}>{renderInline(l, refMap, onSelectReference, `q-${idx}-${j}`)}</p>
          ))}
        </blockquote>
      );
    case "ul":
      return (
        <ul key={idx}>
          {block.items.map((item, j) => (
            <li key={j}>{renderInline(item, refMap, onSelectReference, `ul-${idx}-${j}`)}</li>
          ))}
        </ul>
      );
    case "ol":
      return (
        <ol key={idx}>
          {block.items.map((item, j) => (
            <li key={j}>{renderInline(item, refMap, onSelectReference, `ol-${idx}-${j}`)}</li>
          ))}
        </ol>
      );
    case "table":
      return (
        <div key={idx} className="md-table-wrap">
          <table>
            <thead>
              <tr>
                {block.headers.map((h, j) => (
                  <th key={j}>{renderInline(h, refMap, onSelectReference, `th-${idx}-${j}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {row.map((cell, cIdx) => (
                    <td key={cIdx}>
                      {renderInline(cell, refMap, onSelectReference, `td-${idx}-${rIdx}-${cIdx}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "paragraph":
      return (
        <p key={idx}>{renderInline(block.text, refMap, onSelectReference, `p-${idx}`)}</p>
      );
  }
}

function renderInline(
  text: string,
  refMap: Map<string, PublicationReference>,
  onSelectReference: ((refId: string) => void) | undefined,
  keyPrefix: string
): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  // Tokenizes: image ![alt](url), link [label](url), citation [@id, loc], footnote [^id],
  // inline code `...`, inline math $...$, bold **...**, italic *...*
  const tokenRe =
    /!\[([^\]]*)\]\(([^)\s]+)\)|\[([^\]]+)\]\(([^)\s]+)\)|\[@([A-Za-z0-9][A-Za-z0-9._:-]{0,63})(?:,\s*([^\]]+))?\]|\[\^([A-Za-z0-9._:-]+)\]|`([^`]+)`|\$([^$\n]+)\$|\*\*([^*]+)\*\*|\*([^*\n]+)\*/g;

  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let tokenIdx = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIdx) {
      nodes.push(text.slice(lastIdx, match.index));
    }

    const key = `${keyPrefix}-${tokenIdx++}`;
    if (match[1] !== undefined && match[2] !== undefined) {
      // External image blocked by MIP-09 privacy policy (never auto-fetch external media)
      const alt = match[1] || "External image";
      const url = match[2];
      nodes.push(
        <span key={key} className="md-blocked-media">
          <ShieldAlert size={14} aria-hidden="true" />
          <span>
            External media blocked (MIP-09): <strong>{alt}</strong>
          </span>
          <CopyUrlButton url={url} />
        </span>
      );
    } else if (match[3] !== undefined && match[4] !== undefined) {
      const label = match[3];
      const url = match[4];
      if (isSafeHttpUrl(url)) {
        nodes.push(
          <a
            key={key}
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            className="md-link"
            title={`External link: ${url}`}
          >
            {label}
          </a>
        );
      } else {
        nodes.push(
          <span key={key} className="md-unsafe-link" title="Blocked unsafe URI scheme">
            {label}
          </span>
        );
      }
    } else if (match[5] !== undefined) {
      const refId = match[5];
      const locator = match[6];
      const refObj = refMap.get(refId);
      const label = locator ? `@${refId}, ${locator}` : `@${refId}`;
      nodes.push(
        <button
          key={key}
          type="button"
          className={`md-citation ${refObj ? "is-resolved" : "is-missing"}`}
          title={refObj ? refObj.title : `Unresolved citation: ${refId}`}
          onClick={() => onSelectReference?.(refId)}
        >
          [{label}]
        </button>
      );
    } else if (match[7] !== undefined) {
      const fnId = match[7];
      nodes.push(
        <a key={key} href={`#fn-${fnId}`} className="md-fn-ref">
          [{fnId}]
        </a>
      );
    } else if (match[8] !== undefined) {
      nodes.push(
        <code key={key} className="md-inline-code">
          {match[8]}
        </code>
      );
    } else if (match[9] !== undefined) {
      nodes.push(
        <code key={key} className="md-inline-math" title="Math">
          {match[9]}
        </code>
      );
    } else if (match[10] !== undefined) {
      nodes.push(<strong key={key}>{match[10]}</strong>);
    } else if (match[11] !== undefined) {
      nodes.push(<em key={key}>{match[11]}</em>);
    }

    lastIdx = tokenRe.lastIndex;
  }

  if (lastIdx < text.length) {
    nodes.push(text.slice(lastIdx));
  }
  return nodes;
}
