// SPDX-License-Identifier: AGPL-3.0-only

import { useMemo } from "react";
import { cn } from "../../lib/format";

export interface DiffLine {
  kind: "add" | "del" | "ctx" | "hunk";
  text: string;
  oldNum?: number;
  newNum?: number;
}

export interface DiffViewProps {
  /** Pre-formatted unified diff text (takes precedence over oldText/newText when provided). */
  diff?: string | null;
  /** Original content for computing a line-by-line diff. */
  oldText?: string | null;
  /** New content for computing a line-by-line diff. */
  newText?: string | null;
  /** Optional header title. */
  title?: string;
  /** Message when both inputs are empty or identical. */
  emptyMessage?: string;
  className?: string;
}

const MAX_LCS_CELLS = 400_000;

export function parseUnifiedDiff(diff: string): DiffLine[] {
  const lines = diff.replace(/\r\n/g, "\n").split("\n");
  const out: DiffLine[] = [];
  let oldNum = 1;
  let newNum = 1;

  for (const line of lines) {
    if (line.startsWith("@@")) {
      const m = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(line);
      if (m) {
        oldNum = Number(m[1]);
        newNum = Number(m[2]);
      }
      out.push({ kind: "hunk", text: line });
    } else if (line.startsWith("+++") || line.startsWith("---")) {
      out.push({ kind: "hunk", text: line });
    } else if (line.startsWith("+")) {
      out.push({ kind: "add", text: line.slice(1), newNum: newNum++ });
    } else if (line.startsWith("-")) {
      out.push({ kind: "del", text: line.slice(1), oldNum: oldNum++ });
    } else {
      const text = line.startsWith(" ") ? line.slice(1) : line;
      out.push({ kind: "ctx", text, oldNum: oldNum++, newNum: newNum++ });
    }
  }
  return out;
}

export function computeLineDiff(oldText: string, newText: string): DiffLine[] {
  if (!oldText && !newText) return [];
  const a = oldText ? oldText.replace(/\r\n/g, "\n").split("\n") : [];
  const b = newText ? newText.replace(/\r\n/g, "\n").split("\n") : [];
  const n = a.length;
  const m = b.length;

  // Fallback for very large files to stay responsive.
  if (n * m > MAX_LCS_CELLS) {
    const out: DiffLine[] = [];
    for (let i = 0; i < n; i++) out.push({ kind: "del", text: a[i], oldNum: i + 1 });
    for (let j = 0; j < m; j++) out.push({ kind: "add", text: b[j], newNum: j + 1 });
    return out;
  }

  const dp = new Int32Array((n + 1) * (m + 1));
  const stride = m + 1;
  for (let i = n - 1; i >= 0; i--) {
    const row = i * stride;
    const nextRow = (i + 1) * stride;
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[row + j] = dp[nextRow + j + 1] + 1;
      } else {
        const down = dp[nextRow + j];
        const right = dp[row + j + 1];
        dp[row + j] = down >= right ? down : right;
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ kind: "ctx", text: a[i], oldNum: i + 1, newNum: j + 1 });
      i++;
      j++;
    } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
      out.push({ kind: "del", text: a[i], oldNum: i + 1 });
      i++;
    } else {
      out.push({ kind: "add", text: b[j], newNum: j + 1 });
      j++;
    }
  }
  while (i < n) {
    out.push({ kind: "del", text: a[i], oldNum: i + 1 });
    i++;
  }
  while (j < m) {
    out.push({ kind: "add", text: b[j], newNum: j + 1 });
    j++;
  }
  return out;
}

export function DiffView({
  diff,
  oldText,
  newText,
  title,
  emptyMessage = "No differences to display.",
  className,
}: DiffViewProps) {
  const lines = useMemo(() => {
    if (diff !== undefined && diff !== null) {
      return diff.trim() ? parseUnifiedDiff(diff) : [];
    }
    return computeLineDiff(oldText ?? "", newText ?? "");
  }, [diff, oldText, newText]);

  const stats = useMemo(() => {
    let added = 0;
    let removed = 0;
    for (const l of lines) {
      if (l.kind === "add") added++;
      else if (l.kind === "del") removed++;
    }
    return { added, removed };
  }, [lines]);

  return (
    <div
      className={cn(
        "rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] overflow-hidden shrink-0",
        className,
      )}
      data-testid="diff-view"
    >
      <div className="flex items-center justify-between gap-2 border-b border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-1.5 text-xs">
        <span className="font-mono font-medium text-[var(--text-primary)] truncate">{title || "Diff"}</span>
        <div className="flex items-center gap-2 font-mono text-xs shrink-0">
          <span className="text-[var(--ok)]">+{stats.added}</span>
          <span className="text-[var(--danger)]">-{stats.removed}</span>
        </div>
      </div>

      {lines.length === 0 ? (
        <div className="px-4 py-6 text-center text-xs text-[var(--text-muted)]">{emptyMessage}</div>
      ) : (
        <div
          className="overflow-x-auto max-h-[28rem] overflow-y-auto"
          tabIndex={0}
          role="region"
          aria-label={title ? `${title} diff` : "Diff content"}
        >
          <table className="w-full border-collapse font-mono text-sm leading-5">
            <tbody>
              {lines.map((line, idx) => {
                const rowClass =
                  line.kind === "add"
                    ? "bg-[var(--ok-soft)]/70 text-[var(--text-primary)]"
                    : line.kind === "del"
                      ? "bg-[var(--danger-soft)]/70 text-[var(--text-primary)]"
                      : line.kind === "hunk"
                        ? "bg-[var(--accent-soft)]/60 text-[var(--accent)]"
                        : "text-[var(--text-secondary)]";
                const prefix = line.kind === "add" ? "+" : line.kind === "del" ? "-" : line.kind === "hunk" ? "" : " ";
                const prefixColor =
                  line.kind === "add"
                    ? "text-[var(--ok)]"
                    : line.kind === "del"
                      ? "text-[var(--danger)]"
                      : "text-[var(--text-muted)]";

                return (
                  <tr key={idx} className={rowClass} data-diff-kind={line.kind}>
                    <td className="select-none px-2 py-0 text-right text-xs text-[var(--text-muted)] w-9 border-r border-[var(--border-default)]/60">
                      {line.oldNum ?? ""}
                    </td>
                    <td className="select-none px-2 py-0 text-right text-xs text-[var(--text-muted)] w-9 border-r border-[var(--border-default)]/60">
                      {line.newNum ?? ""}
                    </td>
                    <td className={cn("select-none px-1.5 py-0 font-bold w-4", prefixColor)}>{prefix}</td>
                    <td className="px-2 py-0 whitespace-pre">{line.text}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
