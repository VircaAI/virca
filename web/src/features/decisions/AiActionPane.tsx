// SPDX-License-Identifier: AGPL-3.0-only

import { useState } from "react";
import { api } from "../../api/client";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";

/** An incident rule action (AI or flow) whose Run-as role's run ceiling is above the approval-free level. */
export interface AiActionApproval {
  id: number;
  rule: string;
  kind: "ai" | "flow";
  /** The AI guide or the ActionFlow name. */
  subject: string;
  run_as: string;
  /** The Run-as role's run ceiling this approval covers. */
  run_max: string;
  status: "pending" | "approved" | "rejected";
  requested_by: string;
  requested_ms: number;
  decided_by: string;
  can_decide?: boolean;
}

export function AiActionPane({ a, onMutated }: { a: AiActionApproval; onMutated: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function decide(approve: boolean) {
    setBusy(true);
    setError("");
    try {
      await api.post(`/api/incident-action-approvals/${a.id}/decide`, { approve, note: "" });
      toast.push(approve ? "Rule action approved." : "Rule action rejected.", "ok");
      onMutated();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="p-4 space-y-4 overflow-y-auto">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Incident {a.kind === "flow" ? "flow" : "AI"} action · {a.rule}</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Asked by {a.requested_by}, {when(a.requested_ms)}. Once approved, the {a.kind === "flow" ? `flow ${a.subject}` : "AI"} acting as {a.run_as} may start
              ActionBooks and ActionFlows up to {a.run_max} (the role's run ceiling) for this rule without asking each time.
              Changing the guide, flow or Run as, or raising that role's ceiling, asks again.
            </p>
          </div>
          <Badge tone={a.status === "approved" ? "ok" : a.status === "rejected" ? "danger" : "warn"}>{a.status}</Badge>
        </CardHeader>
        <CardBody className="space-y-2 text-xs">
          <div><strong>Run as</strong> {a.run_as}</div>
          <div><strong>Runs up to</strong> {a.run_max}</div>
          <div><strong>{a.kind === "flow" ? "ActionFlow" : "Guide"}</strong> <span className="[overflow-wrap:anywhere]">{a.subject}</span></div>
          <FieldError message={error} />
          {a.status === "pending" && a.can_decide && (
            <div className="flex gap-2">
              <Button variant="primary" disabled={busy} onClick={() => void decide(true)}>Approve</Button>
              <Button variant="danger" disabled={busy} onClick={() => void decide(false)}>Reject</Button>
            </div>
          )}
          {a.status === "pending" && !a.can_decide && (
            <p className="m-0 text-[var(--ink-3)]">Deciding needs run.approve up to {a.run_max} (your own request also self.decide).</p>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
