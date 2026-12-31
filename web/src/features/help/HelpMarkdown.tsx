// SPDX-License-Identifier: AGPL-3.0-only

import { yamlLanguage } from "@codemirror/lang-yaml";
import type { HighlightStyle } from "@codemirror/language";
import { highlightTree } from "@lezer/highlight";
import { Check, Copy } from "lucide-react";
import { createElement, useEffect, useMemo, useState, type ReactNode } from "react";
import { darkCode, darkHighlight, lightHighlight } from "../../components/editor/highlightStyles";
import { parseInline, parseMarkdown, type Block, type Inline } from "../reports/markdown";

/**
 * Reference text written as light markdown (`##` sections, tables, lists, ```yaml fences, `inline`
 * code), rendered in Help's own style: sections become headings "On this page" lists, YAML is
 * highlighted with the code editors' colors (light and dark), `{{...}}` values are marked. No HTML
 * from the text is ever injected (the report parser builds a plain tree).
 */

function useDocTheme(): "light" | "dark" {
  const read = () => (document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  const [theme, setTheme] = useState<"light" | "dark">(read);
  useEffect(() => {
    const o = new MutationObserver(() => setTheme(read()));
    o.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => o.disconnect();
  }, []);
  return theme;
}

/** A HighlightStyle's CSS, put in the page once (CodeMirror does this itself inside an editor). */
function mount(style: HighlightStyle): void {
  const mod = style.module as unknown as { constructor: { mount(root: Document, m: unknown): void } } | null;
  if (mod) mod.constructor.mount(document, mod);
}

const TEMPLATE = /\{\{[^{}]*\}\}/g;

type Piece = { text: string; cls: string; tpl: boolean };

/** `code` split into pieces with the style's token classes, and `{{...}}` values marked. */
export function highlightYaml(code: string, style: HighlightStyle): Piece[] {
  const cls = new Array<string>(code.length).fill("");
  highlightTree(yamlLanguage.parser.parse(code), style, (from, to, classes) => {
    for (let i = from; i < to; i++) cls[i] = classes;
  });
  const tpl = new Array<boolean>(code.length).fill(false);
  for (const m of code.matchAll(TEMPLATE)) for (let i = m.index; i < m.index + m[0].length; i++) tpl[i] = true;
  const out: Piece[] = [];
  for (let i = 0; i < code.length; i++) {
    const last = out[out.length - 1];
    if (last && last.cls === cls[i] && last.tpl === tpl[i]) last.text += code[i];
    else out.push({ text: code[i], cls: cls[i], tpl: tpl[i] });
  }
  return out;
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const theme = useDocTheme();
  const [copied, setCopied] = useState(false);
  const style = theme === "dark" ? darkHighlight : lightHighlight;
  useEffect(() => mount(style), [style]);
  const pieces = useMemo(() => (lang === "yaml" ? highlightYaml(code, style) : [{ text: code, cls: "", tpl: false }]), [lang, code, style]);
  const copy = () => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    <div className="help-code relative" data-lang={lang || undefined} data-theme={theme}>
      <button type="button" className="help-code-copy" aria-label="Copy code" title="Copy" onClick={copy}>
        {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
      <pre
        className="m-0 overflow-x-auto whitespace-pre rounded-lg border border-[var(--border-default)] p-3 font-mono text-xs leading-[1.55]"
        style={theme === "dark" ? { background: darkCode.background, color: darkCode.text } : { background: "var(--bg-surface)", color: "var(--text-primary)" }}
        tabIndex={0}
      >
        <code>
          {pieces.map((p, i) => (
            <span key={i} className={[p.cls, p.tpl ? "help-tpl" : ""].filter(Boolean).join(" ") || undefined}>{p.text}</span>
          ))}
        </code>
      </pre>
    </div>
  );
}

function renderInline(nodes: Inline[], key = ""): ReactNode[] {
  return nodes.map((n, k) => {
    const id = `${key}${k}`;
    switch (n.t) {
      case "text":
        return n.v;
      case "code":
        return <code key={id} className="help-inline-code">{n.v}</code>;
      case "strong":
        return <strong key={id}>{renderInline(n.c, `${id}.`)}</strong>;
      case "em":
        return <em key={id}>{renderInline(n.c, `${id}.`)}</em>;
      case "del":
        return <del key={id}>{renderInline(n.c, `${id}.`)}</del>;
      case "br":
        return <br key={id} />;
      case "link":
        return <a key={id} href={n.href} className="text-[var(--accent)]">{renderInline(n.c, `${id}.`)}</a>;
    }
  });
}

const md = (s: string) => renderInline(parseInline(s));

function renderBlocks(blocks: Block[], tight = false, key = ""): ReactNode[] {
  return blocks.map((b, k) => {
    const id = `${key}${k}`;
    switch (b.t) {
      case "heading":
        return createElement(
          b.level <= 2 ? "h3" : "h4",
          { key: id, className: b.level <= 2 ? "text-sm font-semibold text-[var(--text-primary)] m-0" : "text-xs font-semibold text-[var(--text-primary)] m-0" },
          md(b.text),
        );
      case "para":
        return tight ? <span key={id}>{md(b.text)}</span> : <p key={id} className="m-0">{md(b.text)}</p>;
      case "code":
      case "badBlock":
        return <CodeBlock key={id} lang={b.lang} code={b.text} />;
      case "list": {
        const items = b.items.map((it, n) => <li key={n}>{renderBlocks(it, b.tight, `${id}.${n}.`)}</li>);
        return b.ordered
          ? <ol key={id} start={b.start} className="m-0 list-decimal space-y-1 pl-5">{items}</ol>
          : <ul key={id} className="m-0 list-disc space-y-1 pl-5">{items}</ul>;
      }
      case "table":
        return (
          <div key={id} className="overflow-x-auto" role="region" aria-label="Table" tabIndex={0}>
            <table className="virca-table">
              <thead>
                <tr>{b.head.map((h, n) => <th key={n} style={{ textAlign: b.align[n] ?? undefined }}>{md(h)}</th>)}</tr>
              </thead>
              <tbody>
                {b.rows.map((r, n) => (
                  <tr key={n}>{r.map((c, m) => <td key={m} style={{ textAlign: b.align[m] ?? undefined }}>{md(c)}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      case "quote":
      case "callout":
        return <blockquote key={id} className="m-0 border-l-2 border-[var(--border-default)] pl-3">{renderBlocks(b.blocks, false, `${id}.`)}</blockquote>;
      case "hr":
        return <hr key={id} />;
      default:
        return null;
    }
  });
}

export function HelpMarkdown({ text }: { text: string }) {
  const blocks = useMemo(() => parseMarkdown(text), [text]);
  return <div className="help-markdown virca-stack">{renderBlocks(blocks)}</div>;
}
