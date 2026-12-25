// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ErrorNotice } from "../../../components/ui/ErrorNotice";
import { FieldError, Input, Label, Select, Textarea } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { useToast } from "../../../components/ui/Toast";
import { when } from "../../../lib/format";
import type { SettingsSubPageProps } from "../SettingsLayout";

interface TokenFacts {
  name: string;
  role: string;
  decide_max: string | null;
  can_approve: boolean;
}

export interface AiApproverResponse {
  config: { enabled: boolean; token: string; scope: { tokens: string[]; roles: string[] }; timeout_min: number; guide: string };
  tokens: TokenFacts[];
  status: {
    queue_depth: number;
    queue_capacity: number;
    ai_enabled: boolean;
    consumer: { last_run_ms: number; runs: number; restarts: number; last_error: string };
  };
  recent: { approval_id: string; state: string; reason: string; updated_ms: number; trace: string }[];
  can_edit: boolean;
}

const KEY = ["settings", "ai-approver"];
const list = (v: string) => v.split(",").map((x) => x.trim()).filter(Boolean);

const TONE: Record<string, "ok" | "danger" | "warn" | "neutral"> = { approved: "ok", rejected: "danger", escalated: "warn" };

/** Settings → AI approver: an MCP token that decides run approvals routed to it, in place of a person. */
export function AiApproverPage(_props: SettingsSubPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<AiApproverResponse>("/api/ai-approver"), refetchInterval: 15_000 });
  const [token, setToken] = useState("");
  const [tokens, setTokens] = useState("");
  const [roles, setRoles] = useState("");
  const [timeout, setTimeoutMin] = useState("10");
  const [guide, setGuide] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const c = q.data?.config;
  useEffect(() => {
    if (!c) return;
    setToken(c.token);
    setTokens(c.scope.tokens.join(", "));
    setRoles(c.scope.roles.join(", "));
    setTimeoutMin(String(c.timeout_min));
    setGuide(c.guide);
  }, [c]);

  async function save(body: Record<string, unknown>, done: string) {
    setBusy(true);
    setError("");
    try {
      qc.setQueryData(KEY, await api.put<AiApproverResponse>("/api/ai-approver", body));
      toast.push(done, "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!q.data || !c) return <Skeleton className="h-64 w-full" />;
  const d = q.data;
  const picked = d.tokens.find((t) => t.name === token);
  const consumer = d.status.consumer;

  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI approver</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              An MCP token that decides run approvals in place of a person, at once and under the same rules: a request
              from a requester in its scope gives the first approval step to it when its role covers the severity; it never
              decides its own request. It approves or rejects with a reason, or defers, through one AI call on a VPILOT
              (prompt approve_work, route approval). Above its decide_max, when it defers or fails, when AI is off and after
              the timeout, the step goes back to the people of the approval line.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={c.enabled ? "ok" : "neutral"}>{c.enabled ? "On" : "Off"}</Badge>
            <Switch label="AI approver enabled" checked={c.enabled} disabled={!d.can_edit || busy}
              onChange={(on) => void save({ enabled: on }, on ? "AI approver turned on." : "AI approver turned off.")} />
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <Label htmlFor="aa-token">Run as (MCP token)</Label>
              <Select id="aa-token" value={token} disabled={!d.can_edit} onChange={(e) => setToken(e.target.value)}>
                <option value="">Choose a token</option>
                {d.tokens.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.role})</option>)}
              </Select>
              {picked && (
                <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]" data-testid="aa-token-facts">
                  Role {picked.role} · decides up to {picked.decide_max ?? "nothing"} ·{" "}
                  {picked.can_approve ? "holds run.approve" : <span className="text-[var(--warn-ink)]">this role cannot approve runs: every request will be escalated</span>}
                </p>
              )}
            </div>
            <div>
              <Label htmlFor="aa-timeout">Escalate after (minutes)</Label>
              <Input id="aa-timeout" type="number" min={1} max={1440} value={timeout} disabled={!d.can_edit} onChange={(e) => setTimeoutMin(e.target.value)} />
            </div>
            <div>
              <Label htmlFor="aa-tokens">Requesters: tokens</Label>
              <Input id="aa-tokens" placeholder="ops_ai, watcher" value={tokens} disabled={!d.can_edit} onChange={(e) => setTokens(e.target.value)} />
            </div>
            <div>
              <Label htmlFor="aa-roles">Requesters: roles</Label>
              <Input id="aa-roles" placeholder="ai-operator" value={roles} disabled={!d.can_edit} onChange={(e) => setRoles(e.target.value)} />
            </div>
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Scope: requests from these MCP tokens or from tokens with these roles. Both empty: every MCP token. Requests from
            people always go to people.
          </p>
          <div>
            <Label htmlFor="aa-guide">Guide (added to approve_work)</Label>
            <Textarea id="aa-guide" rows={3} value={guide} disabled={!d.can_edit} placeholder="Approve log cleanups on web hosts; defer anything on db hosts."
              onChange={(e) => setGuide(e.target.value)} />
          </div>
          <FieldError message={error} />
          {d.can_edit && (
            <Button variant="primary" disabled={busy} onClick={() => void save({
              token, timeout_min: Number(timeout), guide, scope: { tokens: list(tokens), roles: list(roles) },
            }, "AI approver saved.")}>Save</Button>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader><CardTitle>Status</CardTitle></CardHeader>
        <CardBody className="space-y-2 text-xs" >
          <p className="m-0" data-testid="aa-status">
            Queue {d.status.queue_depth}/{d.status.queue_capacity} · consumer last ran {consumer.last_run_ms ? when(consumer.last_run_ms) : "never"} ·{" "}
            {consumer.runs} decided · {consumer.restarts} restarts · AI {d.status.ai_enabled ? "on" : "off (requests are escalated)"}
            {consumer.last_error && <> · last error: {consumer.last_error}</>}
          </p>
          {d.recent.length === 0 ? (
            <p className="m-0 text-[var(--text-muted)]">No decisions yet.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="Recent AI approver decisions" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>When</th><th>Request</th><th>Outcome</th><th>Reason</th><th /></tr></thead>
                <tbody>
                  {d.recent.map((r) => (
                    <tr key={r.approval_id}>
                      <td className="whitespace-nowrap">{when(r.updated_ms)}</td>
                      <td className="font-mono"><a className="text-[var(--accent)] hover:underline" href={`#approvals/${r.approval_id}`}>{r.approval_id.slice(0, 8)}</a></td>
                      <td><Badge tone={TONE[r.state] ?? "neutral"}>{r.state}</Badge></td>
                      <td className="[overflow-wrap:anywhere]">{r.reason}</td>
                      <td className="text-right"><a className="text-[var(--accent)] hover:underline" href={r.trace} target="_blank" rel="noreferrer">Trace</a></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
