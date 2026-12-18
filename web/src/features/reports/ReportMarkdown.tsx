// SPDX-License-Identifier: AGPL-3.0-only

import { AlertOctagon, AlertTriangle, ArrowDownRight, ArrowUpRight, Info } from "lucide-react";
import { createElement, useMemo, type ReactNode } from "react";
import { ReportChart } from "./ReportChart";
import { parseInline, parseMarkdown, type Block, type Inline, type ValueSpec } from "./markdown";

function renderInline(nodes: Inline[], keyPrefix = ""): ReactNode[] {
  return nodes.map((n, k) => {
    const key = `${keyPrefix}${k}`;
    switch (n.t) {
      case "text":
        return n.v;
      case "code":
        return <code key={key}>{n.v}</code>;
      case "strong":
        return <strong key={key}>{renderInline(n.c, key + ".")}</strong>;
      case "em":
        return <em key={key}>{renderInline(n.c, key + ".")}</em>;
      case "del":
        return <del key={key}>{renderInline(n.c, key + ".")}</del>;
      case "br":
        return <br key={key} />;
      case "link": {
        const external = !n.href.startsWith("#");
        return (
          <a key={key} href={n.href} {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}>
            {renderInline(n.c, key + ".")}
          </a>
        );
      }
    }
  });
}

function Text({ md }: { md: string }) {
  return <>{renderInline(parseInline(md))}</>;
}

function ValueCard({ spec }: { spec: ValueSpec }) {
  const d = spec.delta;
  return (
    <div className="report-value">
      {spec.label && <div className="report-value-label">{spec.label}</div>}
      <div className="report-value-num">{spec.text || "—"}</div>
      {d !== undefined && d !== 0 && (
        <div className="report-value-delta" data-dir={d > 0 ? "up" : "down"}>
          {d > 0 ? <ArrowUpRight className="h-3.5 w-3.5" /> : <ArrowDownRight className="h-3.5 w-3.5" />}
          {d > 0 ? "+" : ""}
          {Number(d.toPrecision(6)).toLocaleString()}
        </div>
      )}
    </div>
  );
}

const CALLOUT_ICON = { info: Info, warn: AlertTriangle, error: AlertOctagon } as const;

function renderBlocks(blocks: Block[], tight = false, keyPrefix = ""): ReactNode[] {
  const out: ReactNode[] = [];
  for (let k = 0; k < blocks.length; k += 1) {
    const b = blocks[k]!;
    const key = `${keyPrefix}${k}`;
    switch (b.t) {
      case "heading":
        out.push(createElement(`h${b.level}`, { key }, <Text md={b.text} />));
        break;
      case "para":
        out.push(tight ? <Text key={key} md={b.text} /> : <p key={key}><Text md={b.text} /></p>);
        break;
      case "code":
        out.push(
          <pre key={key} data-lang={b.lang || undefined}>
            <code>{b.text}</code>
          </pre>,
        );
        break;
      case "hr":
        out.push(<hr key={key} />);
        break;
      case "chart":
        out.push(<ReportChart key={key} spec={b.spec} />);
        break;
      case "value": {
        // Consecutive value cards share one row.
        const cards: ValueSpec[] = [b.spec];
        while (blocks[k + 1]?.t === "value") {
          k += 1;
          cards.push((blocks[k] as Extract<Block, { t: "value" }>).spec);
        }
        out.push(
          <div key={key} className="report-values">
            {cards.map((c, n) => (
              <ValueCard key={n} spec={c} />
            ))}
          </div>,
        );
        break;
      }
      case "badBlock":
        out.push(
          <div key={key} className="report-bad-block">
            <div>
              Could not read the {b.lang} block: {b.error}
            </div>
            <pre>
              <code>{b.text}</code>
            </pre>
          </div>,
        );
        break;
      case "quote":
        out.push(<blockquote key={key}>{renderBlocks(b.blocks, false, key + ".")}</blockquote>);
        break;
      case "callout": {
        const Icon = CALLOUT_ICON[b.level];
        out.push(
          <div key={key} className="report-callout" data-level={b.level} role={b.level === "info" ? "note" : "alert"}>
            <Icon className="report-callout-icon h-4 w-4" aria-hidden />
            <div className="report-callout-body">{renderBlocks(b.blocks, false, key + ".")}</div>
          </div>,
        );
        break;
      }
      case "list": {
        const items = b.items.map((item, n) => <li key={n}>{renderBlocks(item, b.tight, `${key}.${n}.`)}</li>);
        out.push(
          b.ordered ? (
            <ol key={key} start={b.start !== 1 ? b.start : undefined}>
              {items}
            </ol>
          ) : (
            <ul key={key}>{items}</ul>
          ),
        );
        break;
      }
      case "table":
        out.push(
          <div key={key} className="report-table-wrap">
            <table className="report-table">
              <thead>
                <tr>
                  {b.head.map((h, c) => (
                    <th key={c} style={b.align[c] ? { textAlign: b.align[c]! } : undefined}>
                      <Text md={h} />
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {b.rows.map((row, r) => (
                  <tr key={r}>
                    {row.map((cell, c) => (
                      <td key={c} className={b.align[c] === "right" ? "num" : undefined} style={b.align[c] ? { textAlign: b.align[c]! } : undefined}>
                        <Text md={cell} />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>,
        );
        break;
    }
  }
  return out;
}

/** Render an ActionPage markdown document as React elements (no raw HTML is ever injected). */
export function ReportMarkdown({ markdown }: { markdown: string }) {
  const blocks = useMemo(() => parseMarkdown(markdown), [markdown]);
  return <div className="report-doc">{renderBlocks(blocks)}</div>;
}
