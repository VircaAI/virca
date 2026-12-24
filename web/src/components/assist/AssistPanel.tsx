// SPDX-License-Identifier: AGPL-3.0-only

import { Loader2, Sparkles } from "lucide-react";
import { useState, type ReactNode } from "react";
import { DiffView } from "../common/DiffView";
import { Button } from "../ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../ui/Card";
import { FieldError, Label, Textarea } from "../ui/Input";

/** One button of the panel: what it asks the AI to do. */
export interface AssistAction {
  mode: string;
  label: string;
  /** The main action (Draft/Revise): shown as the primary button. */
  primary?: boolean;
  /** Needs the "What you want" text. */
  needsRequest?: boolean;
  /** When set, the action cannot run now; this says why (tooltip). */
  disabledReason?: string;
}

/** What the AI proposed: the full new editor text and short notes, plus an optional verdict. */
export interface AssistOutcome {
  proposed: string;
  notes: string[];
  /** e.g. a validity badge, shown above the diff. */
  verdict?: ReactNode;
}

/**
 * Ask AI beside an editor: a side panel that sends a request, shows the proposal as notes and a
 * diff against the editor, and only fills the editor on Apply. It never saves or runs anything.
 */
export function AssistPanel({
  help,
  placeholder,
  current,
  actions,
  run,
  onApply,
  resultTestId = "assist-result",
}: {
  help: string;
  placeholder: string;
  current: string;
  actions: AssistAction[];
  run: (mode: string, request: string) => Promise<AssistOutcome>;
  onApply: (text: string) => void;
  resultTestId?: string;
}) {
  const [request, setRequest] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<AssistOutcome | null>(null);
  async function ask(a: AssistAction) {
    if (a.needsRequest && !request.trim()) {
      setError("Say what you want first.");
      return;
    }
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await run(a.mode, request));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const changed = result !== null && result.proposed !== current;
  return (
    <Card className="flex h-full min-h-0 flex-col" aria-label="Ask AI">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-1.5">
            <Sparkles className="h-4 w-4 text-[var(--accent)]" aria-hidden />
            Ask AI
          </CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">{help}</p>
        </div>
      </CardHeader>
      <CardBody className="flex min-h-0 flex-1 flex-col gap-3">
        <div>
          <Label htmlFor="assist-request">What you want</Label>
          <Textarea
            id="assist-request"
            rows={3}
            maxLength={2000}
            value={request}
            placeholder={placeholder}
            onChange={(e) => setRequest(e.target.value)}
          />
        </div>
        <div className="flex flex-wrap gap-2">
          {actions.map((a) => (
            <span key={a.mode} title={a.disabledReason}>
              <Button
                size="sm"
                variant={a.primary ? "primary" : "secondary"}
                disabled={busy || Boolean(a.disabledReason)}
                onClick={() => void ask(a)}
              >
                {a.label}
              </Button>
            </span>
          ))}
        </div>
        <FieldError message={error} />
        <div className="min-h-0 flex-1 overflow-y-auto" aria-live="polite">
          {busy && (
            <div className="space-y-2" role="status" aria-label="Asking the AI">
              <p className="m-0 flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Asking the AI…
              </p>
              <Skeleton className="h-4 w-3/4" />
              <Skeleton className="h-4 w-1/2" />
              <Skeleton className="h-24 w-full" />
            </div>
          )}
          {result && (
            <div className="space-y-3" data-testid={resultTestId}>
              {result.notes.length > 0 && (
                <ul className="m-0 list-disc space-y-1 pl-4 text-xs">
                  {result.notes.map((n, i) => <li key={i}>{n}</li>)}
                </ul>
              )}
              {changed ? (
                <>
                  {result.verdict}
                  <DiffView title="Proposed change" oldText={current} newText={result.proposed} />
                </>
              ) : (
                <p className="m-0 text-xs text-[var(--text-muted)]">No change to the editor content.</p>
              )}
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  disabled={!changed}
                  onClick={() => {
                    onApply(result.proposed);
                    setResult(null);
                  }}
                >
                  Apply to editor
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setResult(null)}>Discard</Button>
              </div>
            </div>
          )}
        </div>
      </CardBody>
    </Card>
  );
}

/**
 * The column the panel sits in beside an editor: on wide screens exactly as tall as the editor
 * next to it (the panel scrolls inside); stacked under it, with a minimum height, on narrow ones.
 */
export function AssistColumn({ children }: { children: ReactNode }) {
  return (
    <div className="relative min-h-[26rem] xl:min-h-0">
      <div className="h-full xl:absolute xl:inset-0">{children}</div>
    </div>
  );
}
