// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { api } from "../../api/client";
import { Badge, SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { FieldError, Input, Label, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import type { AiApproverState } from "./AiApproverLabel";
import { RunBreakdownView, type Breakdown } from "./RunBreakdown";

/** A pending flow review step (`GET /api/flow-reviews`). */
export interface FlowReviewStep {
  id: string;
  name: string;
  version: number;
  sha256: string;
  author: string;
  severity: string;
  status: "pending" | "reviewed" | "rejected" | "superseded";
  assignees: string[];
  assign_reason: string;
  created_ms: number;
  assigned_ms: number;
  decided_by: string;
  decided_ms: number;
  note: string;
  max_function_severity: string;
  ai_approver?: AiApproverState | null;
  can_decide: boolean;
  passed_on?: boolean;
}

interface FlowReviewDetail extends FlowReviewStep {
  context: {
    diff: { base_version: number | null; removed?: string[]; added?: string[]; note?: string };
    breakdown: Breakdown;
    references: {
      books: { name: string; exists: boolean; version: number | null; valid: boolean | null; imports_deployed: boolean }[];
      functions: { name: string; severity: string; approved: boolean; deployed: boolean }[];
    };
  };
}

/** One flow review step: what changed since the last review, what the flow does, what it uses; Approve or Reject. */
export function FlowReviewPane({ id, onMutated }: { id: string; onMutated: () => void }) {
  const toast = useToast();
  const q = useQuery({ queryKey: ["decisions", "flow-review", id], queryFn: () => api.get<FlowReviewDetail>(`/api/flow-reviews/${encodeURIComponent(id)}`) });
  const [note, setNote] = useState("");
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const noteId = useId();
  const reasonId = useId();

  async function decide(approve: boolean) {
    setBusy(true);
    setError("");
    try {
      await api.post(`/api/flow-reviews/${encodeURIComponent(id)}/${approve ? "approve" : "reject"}`, { note: approve ? note.trim() : reason.trim() });
      toast.push(approve ? "Flow reviewed: it may run now." : "Review rejected; the author is told why.", approve ? "ok" : "info");
      setRejecting(false);
      void q.refetch();
      onMutated();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (q.error) return <div className="p-4"><ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice></div>;
  if (!q.data) return <div className="p-4"><Skeleton className="h-64 w-full" /></div>;
  const r = q.data;
  const c = r.context;
  const missing = c.references.books.filter((b) => !b.exists || b.valid === false || !b.imports_deployed);
  const unapproved = c.references.functions.filter((f) => !f.approved || !f.deployed);
  return (
    <div className="h-full min-h-0 space-y-4 overflow-y-auto p-4" data-testid="flow-review-pane">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="info">Flow review</Badge>
              <SeverityPill severity={r.max_function_severity} />
              <Badge tone={r.status === "pending" ? "warn" : r.status === "reviewed" ? "ok" : "danger"}>{r.status}</Badge>
              {r.passed_on && <Badge tone="neutral">passed on</Badge>}
            </div>
            <CardTitle className="mt-1">
              <a className="hover:underline" href={`#flows/${encodeURIComponent(r.name)}`}>{r.name}</a> v{r.version}
            </CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              Written by <span className="font-mono">{r.author}</span> · opened {when(r.created_ms)} · assigned {ago(r.assigned_ms)} to{" "}
              <span className="font-mono">{r.assignees.join(", ") || "-"}</span>
              {r.assign_reason && <> ({r.assign_reason})</>}
            </p>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              A flow can act on many hosts, so a version runs only after a review. Approving here is the same review as on the
              flow screen; rejecting closes this step with a reason for the author, and the version stays unreviewed.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-2 text-xs">
          {r.assignees.some((x) => x.startsWith("mcp:")) && (
            <p className="m-0 rounded border border-[var(--line-subtle)] bg-[var(--bg-subtle)] px-2 py-1" data-testid="flow-review-token-hint">
              Assigned to a token ({r.assignees.filter((x) => x.startsWith("mcp:")).join(", ")}): it reviews only when someone
              uses it over MCP. The AI approver decides run approvals only; otherwise the step timeout passes this on.
            </p>
          )}
          {r.status === "rejected" && <p className="m-0 text-[var(--danger-ink)]">Rejected by {r.decided_by}: {r.note}</p>}
          {r.status === "pending" && r.can_decide && (
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <Label htmlFor={noteId}>Review note (optional)</Label>
                <Input id={noteId} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Checked the steps and target guards" />
              </div>
              <Button variant="primary" disabled={busy} onClick={() => void decide(true)}>Approve (review)</Button>
              <Button variant="danger" disabled={busy} onClick={() => { setReason(""); setError(""); setRejecting(true); }}>Reject…</Button>
            </div>
          )}
          {r.status === "pending" && !r.can_decide && <p className="m-0 text-[var(--text-muted)]">You are not an assignee of this review step.</p>}
          <FieldError message={!rejecting ? error : ""} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader><CardTitle>Changes since the last review</CardTitle></CardHeader>
        <CardBody className="text-xs"><div data-testid="flow-review-diff">
          {c.diff.base_version ? (
            <>
              <p className="m-0 mb-1">Since v{c.diff.base_version}: {c.diff.added?.length ?? 0} line(s) added, {c.diff.removed?.length ?? 0} removed.</p>
              <pre className="m-0 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-subtle)] p-2 font-mono text-[11px]">
                {[...(c.diff.removed ?? []), ...(c.diff.added ?? [])].join("\n") || "(no line changes)"}
              </pre>
            </>
          ) : (
            <p className="m-0 text-[var(--text-muted)]">{c.diff.note ?? "No earlier reviewed version: review the whole flow."}</p>
          )}
        </div></CardBody>
      </Card>

      <Card>
        <CardHeader><CardTitle>What this flow does</CardTitle></CardHeader>
        <CardBody><RunBreakdownView b={c.breakdown} /></CardBody>
      </Card>

      <Card>
        <CardHeader><CardTitle>Books and functions it uses</CardTitle></CardHeader>
        <CardBody className="space-y-1 text-xs"><div data-testid="flow-review-refs">
          {missing.length === 0 && unapproved.length === 0 ? (
            <Badge tone="ok">every book exists with deployed imports; every function is approved and deployed</Badge>
          ) : null}
          <ul className="m-0 pl-4">
            {c.references.books.map((b) => (
              <li key={b.name}>
                book <span className="font-mono">{b.name}</span> {b.exists ? `v${b.version}` : ""}{" "}
                {!b.exists ? <Badge tone="danger">missing</Badge> : b.valid === false ? <Badge tone="danger">invalid</Badge> : !b.imports_deployed ? <Badge tone="warn">imports not deployed</Badge> : <Badge tone="ok">ok</Badge>}
              </li>
            ))}
            {c.references.functions.map((f) => (
              <li key={f.name}>
                function <span className="font-mono">{f.name}</span> · {f.severity}{" "}
                {!f.approved ? <Badge tone="warn">not approved</Badge> : !f.deployed ? <Badge tone="warn">not deployed</Badge> : <Badge tone="ok">ok</Badge>}
              </li>
            ))}
          </ul>
        </div></CardBody>
      </Card>

      <Dialog
        open={rejecting}
        onOpenChange={(v) => { if (!busy) setRejecting(v); }}
        title={`Reject the review of ${r.name} v${r.version}`}
        description="The step closes as rejected and the author is told why. The version stays unreviewed; a new version opens a new review."
        footer={
          <>
            <Button disabled={busy} onClick={() => setRejecting(false)}>Cancel</Button>
            <Button variant="danger" disabled={busy || !reason.trim()} onClick={() => void decide(false)}>Reject</Button>
          </>
        }
      >
        <Label htmlFor={reasonId}>Reason (sent to the author)</Label>
        <Textarea id={reasonId} value={reason} onChange={(e) => setReason(e.target.value)} required />
        <FieldError message={error} />
      </Dialog>
    </div>
  );
}
