// SPDX-License-Identifier: AGPL-3.0-only

import { lazy, Suspense, useState } from "react";
import { useUnsavedDraft } from "../layout/PreloadRecovery";
import { Button } from "../ui/Button";
import { ErrorBoundary } from "../ui/ErrorBoundary";
import { cn } from "../../lib/format";

/** "sql" is plain text (admin Database console). "page" is an ActionPage template (markdown with template tags) and is shown as plain text. */
export type EditorLanguage = "yaml" | "actionbook" | "actionflow" | "page" | "sql";

export interface EditorDiagnostic {
  line: number;
  col: number;
  severity: "error" | "warning" | "info";
  message: string;
}

export interface EditorSyntaxHints {
  builtins?: readonly string[];
  functions?: readonly string[];
}

export interface CodeEditorProps {
  value: string;
  onChange?: (value: string) => void;
  language: EditorLanguage;
  readOnly?: boolean;
  diagnostics?: readonly EditorDiagnostic[];
  syntaxHints?: EditorSyntaxHints;
  placeholder?: string;
  minHeight?: string;
  className?: string;
  ariaLabel?: string;
}

/**
 * Parse server validation strings (ActionBook `line:col: error: msg`, YAML `line N column M`, or plain lines)
 * into structured 1-based editor diagnostics.
 */
export function parseServerDiagnostics(
  errors: readonly string[] = [],
  warnings: readonly string[] = [],
): EditorDiagnostic[] {
  const out: EditorDiagnostic[] = [];

  const parseLine = (raw: string, defaultSeverity: "error" | "warning"): EditorDiagnostic => {
    const trimmed = String(raw || "").trim();
    const colonMatch = trimmed.match(/^(\d+):(\d+):\s*(?:(error|warning):\s*)?(.*)$/i);
    if (colonMatch) {
      const line = Math.max(1, Number(colonMatch[1]) || 1);
      const col = Math.max(1, Number(colonMatch[2]) || 1);
      const sev = colonMatch[3]?.toLowerCase() === "warning" ? "warning" : defaultSeverity;
      const message = (colonMatch[4] || trimmed).trim();
      return { line, col, severity: sev, message };
    }
    const wordMatch = trimmed.match(/\bline\s+(\d+)(?:\s*,?\s*col(?:umn)?\s+(\d+))?/i);
    if (wordMatch) {
      return {
        line: Math.max(1, Number(wordMatch[1]) || 1),
        col: Math.max(1, Number(wordMatch[2]) || 1),
        severity: defaultSeverity,
        message: trimmed,
      };
    }
    return { line: 1, col: 1, severity: defaultSeverity, message: trimmed };
  };

  for (const err of errors) {
    if (err && err.trim()) out.push(parseLine(err, "error"));
  }
  for (const warn of warnings) {
    if (warn && warn.trim()) out.push(parseLine(warn, "warning"));
  }
  return out;
}

const LazyCodeMirror = lazy(() => import("./CodeMirrorEditor"));

function EditorFallback({
  value,
  minHeight = "320px",
  className,
}: {
  value: string;
  minHeight?: string;
  className?: string;
}) {
  return (
    <div
      data-testid="code-editor-fallback"
      className={cn(
        "rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs text-[var(--text-secondary)] overflow-auto",
        className,
      )}
      style={{ minHeight }}
    >
      <div className="mb-2 flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
        <span className="inline-block h-2 w-2 rounded-full bg-[var(--accent)] animate-pulse" />
        <span>Loading editor…</span>
      </div>
      <pre className="m-0 whitespace-pre-wrap break-words opacity-70">{value || " "}</pre>
    </div>
  );
}

function PlainEditor({ value, onChange, readOnly, minHeight, className, ariaLabel, placeholder }: CodeEditorProps) {
  return (
    <div className={cn("space-y-2", className)}>
      <div role="alert" className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--r-md)] border border-[var(--warn-border)] bg-[var(--warn-soft)] p-2 text-xs text-[var(--warn-ink)]">
        {readOnly ? "Showing plain text." : "Using plain text. Save or copy your draft before reloading."}
        <Button size="sm" onClick={() => window.location.reload()}>Reload page</Button>
      </div>
      <textarea
        aria-label={ariaLabel ?? "Source"}
        placeholder={placeholder}
        readOnly={readOnly || !onChange}
        spellCheck={false}
        className="block w-full resize-y rounded-[var(--r-md)] border border-[var(--line-strong)] bg-[var(--bg-surface)] p-3 font-mono text-sm text-[var(--ink-1)]"
        style={{ minHeight: minHeight ?? "320px" }}
        value={value}
        onChange={(event) => onChange?.(event.target.value)}
      />
    </div>
  );
}

export function LazyCodeEditor({ dirty, ...props }: CodeEditorProps & { dirty?: boolean }) {
  const [initialValue] = useState(props.value);
  useUnsavedDraft(!props.readOnly && (dirty ?? props.value !== initialValue));
  return (
    <ErrorBoundary resetKey={props.language} fallback={<PlainEditor {...props} />}>
      <Suspense fallback={<EditorFallback {...props} />}>
        <LazyCodeMirror {...props} />
      </Suspense>
    </ErrorBoundary>
  );
}
