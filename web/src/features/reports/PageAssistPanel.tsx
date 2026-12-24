// SPDX-License-Identifier: AGPL-3.0-only

import { api } from "../../api/client";
import { AssistPanel } from "../../components/assist/AssistPanel";
import { Badge } from "../../components/ui/Badge";
import type { PageError } from "./api";

interface AssistAnswer {
  proposed: string;
  notes: string[];
  validation: { ok: boolean; errors: PageError[]; warnings: PageError[] };
}

/**
 * Ask AI beside the ActionPage editor: drafts or revises a page, explains it, or fixes the last
 * error. The proposal comes back already validated; applying it only fills the editor, and the
 * person still validates, test-runs and saves.
 */
export function PageAssistPanel({ source, lastError, onApply }: { source: string; lastError: string; onApply: (s: string) => void }) {
  return (
    <AssistPanel
      help="Drafts, explains or fixes this page with the query sources you may read. Never saves or runs."
      placeholder="A weekly report of failed runs per host with a chart"
      current={source}
      resultTestId="page-assist-result"
      actions={[
        { mode: "draft", label: source.trim() ? "Revise" : "Draft", primary: true, needsRequest: true },
        { mode: "explain", label: "Explain", disabledReason: source.trim() ? undefined : "There is no page to explain yet" },
        { mode: "fix", label: "Fix", disabledReason: lastError ? undefined : "Validate first: Fix uses the last validation errors" },
      ]}
      run={async (mode, instruction) => {
        const r = await api.post<AssistAnswer>("/api/pages/assist", { mode, instruction, source, error: lastError });
        return {
          proposed: r.proposed,
          notes: r.notes,
          verdict: r.validation.ok ? (
            <Badge tone="ok">valid ✓</Badge>
          ) : (
            <div className="space-y-1 text-xs">
              <Badge tone="danger">not valid</Badge>
              <ul className="m-0 pl-4 text-[var(--major-ink)]">
                {r.validation.errors.map((e, i) => <li key={i}>line {e.line}: {e.message}</li>)}
              </ul>
            </div>
          ),
        };
      }}
      onApply={onApply}
    />
  );
}
