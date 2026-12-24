// SPDX-License-Identifier: AGPL-3.0-only

import { useState } from "react";
import { api } from "../../api/client";
import { DiffView } from "../../components/common/DiffView";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { FieldError, Label, Textarea } from "../../components/ui/Input";
import type { PageError } from "./api";

type Mode = "draft" | "explain" | "fix";

interface AssistResult {
  mode: Mode;
  proposed: string;
  notes: string[];
  validation: { ok: boolean; errors: PageError[]; warnings: PageError[] };
}

/**
 * Ask AI next to the ActionPage editor: drafts or revises a page, explains it, or fixes the last
 * error. The proposal comes back already validated; applying it only fills the editor, and the
 * person still validates, test-runs and saves.
 */
export function PageAssistPanel({ source, lastError, onApply }: { source: string; lastError: string; onApply: (s: string) => void }) {
  const [instruction, setInstruction] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<AssistResult | null>(null);
  async function ask(mode: Mode) {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.post<AssistResult>("/api/pages/assist", { mode, instruction, source, error: lastError }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <aside className="space-y-2 rounded-lg border border-[var(--border-default)] p-3" aria-label="Ask AI">
      <h3 className="section-title m-0">Ask AI</h3>
      <p className="m-0 text-xs text-[var(--text-muted)]">
        Drafts, explains or fixes this page with the query sources you may read. It never saves or runs: apply the
        proposal, then validate and save.
      </p>
      <div>
        <Label htmlFor="page-assist-ask">What you want</Label>
        <Textarea
          id="page-assist-ask"
          rows={3}
          maxLength={2000}
          value={instruction}
          placeholder="A weekly report of failed runs per host with a chart"
          onChange={(e) => setInstruction(e.target.value)}
        />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="primary" disabled={busy || !instruction.trim()} onClick={() => void ask("draft")}>
          {source.trim() ? "Revise" : "Draft"}
        </Button>
        <Button size="sm" disabled={busy || !source.trim()} onClick={() => void ask("explain")}>Explain</Button>
        <Button size="sm" disabled={busy || !source.trim() || !lastError} onClick={() => void ask("fix")} title={lastError ? undefined : "Validate first: Fix uses the last error"}>
          Fix
        </Button>
      </div>
      {busy && <p className="m-0 text-xs text-[var(--text-muted)]">Asking the AI...</p>}
      <FieldError message={error} />
      {result && (
        <div className="space-y-2" data-testid="page-assist-result">
          {result.notes.length > 0 && (
            <ul className="m-0 list-disc pl-4 text-xs">
              {result.notes.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          )}
          {result.proposed !== source && (
            <>
              <div className="text-xs">
                {result.validation.ok ? (
                  <Badge tone="ok">valid ✓</Badge>
                ) : (
                  <div className="space-y-1">
                    <Badge tone="danger">not valid</Badge>
                    <ul className="m-0 pl-4 text-[var(--danger-ink)]">
                      {result.validation.errors.map((e, i) => <li key={i}>line {e.line}: {e.message}</li>)}
                    </ul>
                  </div>
                )}
              </div>
              <DiffView title="Proposed change" oldText={source} newText={result.proposed} />
            </>
          )}
          {result.proposed === source && <p className="m-0 text-xs text-[var(--text-muted)]">No change to the editor content.</p>}
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={result.proposed === source}
              onClick={() => {
                onApply(result.proposed);
                setResult(null);
              }}
            >
              Apply to editor
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setResult(null)}>Discard</Button>
          </div>
        </div>
      )}
    </aside>
  );
}
