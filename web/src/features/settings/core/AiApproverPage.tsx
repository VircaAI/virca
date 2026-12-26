// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ErrorNotice } from "../../../components/ui/ErrorNotice";
import { FieldError } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { useToast } from "../../../components/ui/Toast";
import { PolicyItemsEditor, type Suggest } from "./PolicyItemsEditor";
import { when } from "../../../lib/format";
import type { SettingsSubPageProps } from "../SettingsLayout";
import { PageLayout } from "../../../components/layout/PageLayout";
import type { RoutePageProps } from "../../../router/routes";

export interface TokenRow {
  name: string;
  role: string;
  enabled: boolean;
  decide_max: string | null;
  policy_version: number;
  policy_items?: number;
  upper: string;
  week: { approved: number; rejected: number; escalated: number };
}

export interface AiApproverResponse {
  tokens: TokenRow[];
  /** Tokens switched on that are no longer live or no longer have the ai-supervisor role. */
  unusable_on?: string[];
  status: {
    queue_depth: number;
    queue_capacity: number;
    ai_enabled: boolean;
    consumer: { last_run_ms: number; runs: number; restarts: number; last_error: string };
  };
  recent: { approval_id: string; state: string; reason: string; updated_ms: number; trace: string; token?: string }[];
  suggest?: Suggest;
  can_edit: boolean;
}

const KEY = ["settings", "ai-approver"];

/** Whether a comma-separated role list includes ai-supervisor (the server's split_roles). */
export function hasSupervisorRole(roles: string): boolean {
  return roles.split(",").map((r) => r.trim()).includes("ai-supervisor");
}



/**
 * The AI approver: every MCP token with the ai-supervisor role can decide the run approvals the
 * approval line routes to it, each switched on by itself and with its own Approval policy.
 */
export function AiApproverPage(_props: SettingsSubPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<AiApproverResponse>("/api/ai-approver"), refetchInterval: 15_000 });
  const asked = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("token") ?? "";
  // `?token=<name>` selects a token (from the MCP page).
  const [selected, setSelected] = useState(asked);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const d = q.data;
  const choices = (d?.tokens ?? []).filter((t) => hasSupervisorRole(t.role));
  useEffect(() => {
    if (!selected && choices.length > 0) setSelected(choices[0].name);
  }, [selected, choices]);

  async function toggle(t: TokenRow, on: boolean) {
    setBusy(true);
    setError("");
    try {
      qc.setQueryData(KEY, await api.put<AiApproverResponse>(`/api/ai-approver/tokens/${encodeURIComponent(t.name)}`, { enabled: on }));
      void qc.invalidateQueries({ queryKey: ["ai-approver", "who"] });
      toast.push(`AI approver ${t.name} turned ${on ? "on" : "off"}.`, "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  // Switching tokens with unsaved policy changes asks first.
  function choose(name: string) {
    if (name !== selected && dirty && !window.confirm("Discard the unsaved policy changes?")) return;
    setDirty(false);
    setSelected(name);
  }

  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!d) return <Skeleton className="h-64 w-full" />;
  const current = choices.find((t) => t.name === selected);
  const consumer = d.status.consumer;

  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI approver tokens</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Every MCP token with the ai-supervisor role can decide run approvals in place of a person, under the same
              rules, on the steps where the approval line names it (for example as the upper approver of an AI token,
              mcp:ai_op → mcp:ai_sup, set in <a className="text-[var(--accent)] hover:underline" href="#settings/chain">Approver chain</a>{" "}
              and <a className="text-[var(--accent)] hover:underline" href="#settings/lines">Approval lines</a>). Each token is
              switched on by itself and decides by its own Approval policy, with one AI call on a VPILOT (prompt
              approve_work), quoting the policy line it relied on; with no policy, or when the policy does not clearly cover
              a request, it defers. It never decides its own request. Above its decide_max, when it defers or fails, or when
              AI is off, the step passes on to its upper approver; a step that waits too long is passed on by the step
              timeout like anyone's. A token that is off leaves its steps to people. Only people change the policies.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-2 p-0">
          {(d.unusable_on ?? []).length > 0 && (
            <p className="m-3 text-xs text-[var(--warn-ink)]" data-testid="aa-token-unusable">
              Switched on but no longer live or no longer ai-supervisor: {(d.unusable_on ?? []).join(", ")}. Their steps pass
              on to the next approver.
            </p>
          )}
          {choices.length === 0 ? (
            <p className="m-3 text-xs text-[var(--text-muted)]" data-testid="aa-no-tokens">
              Create an MCP token with the ai-supervisor role (view + run.approve) in{" "}
              <a className="text-[var(--accent)] hover:underline" href="#mcp">Settings → MCP</a>, then choose it here.
            </p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="AI approver tokens" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Token</th><th>On</th><th>Policy</th><th>Last 7 days</th><th>Upper approver</th><th /></tr></thead>
                <tbody>
                  {choices.map((t) => (
                    <tr key={t.name} className={t.name === selected ? "bg-[var(--bg-subtle)]" : undefined}>
                      <td className="font-mono text-xs">{t.name}<div className="font-sans text-[var(--text-muted)]">decides up to {t.decide_max ?? "nothing"}</div></td>
                      <td><Switch label={`${t.name} AI approver`} checked={t.enabled} disabled={!d.can_edit || busy} onChange={(on) => void toggle(t, on)} /></td>
                      <td className="text-xs">{t.policy_version ? `v${t.policy_version} · ${t.policy_items ?? 0} item(s)` : <span className="text-[var(--warn-ink)]">none (passes all on)</span>}</td>
                      <td className="text-xs">
                        <a className="text-[var(--accent)] hover:underline" href={`#ai-approver-decisions?token=${encodeURIComponent(t.name)}`}>
                          {t.week.approved} approved · {t.week.rejected} rejected · {t.week.escalated} deferred or escalated
                        </a>
                      </td>
                      <td className="font-mono text-xs">{t.upper || <span className="font-sans text-[var(--text-muted)]">default approvers</span>}</td>
                      <td className="text-right"><Button size="sm" variant="ghost" onClick={() => choose(t.name)}>{t.name === selected ? "Editing" : "Edit policy"}</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <FieldError message={error} />
        </CardBody>
      </Card>

      {current && (
        <div className="space-y-4" data-testid="aa-selected">
          <PolicyItemsEditor
            key={current.name}
            token={current.name}
            canEdit={d.can_edit}
            others={choices.filter((t) => t.name !== current.name).map((t) => t.name)}
            suggest={d.suggest ?? { hosts: [], tags: [], groups: [], requesters: [], roles: [], functions: [] }}
            onSaved={() => void q.refetch()}
            onDirty={setDirty}
          />
        </div>
      )}

      <Card>
        <CardHeader><CardTitle>Status</CardTitle></CardHeader>
        <CardBody className="space-y-2 text-xs">
          <p className="m-0" data-testid="aa-status">
            Queue {d.status.queue_depth}/{d.status.queue_capacity} · consumer last ran {consumer.last_run_ms ? when(consumer.last_run_ms) : "never"} ·{" "}
            {consumer.runs} decided · {consumer.restarts} restarts · AI {d.status.ai_enabled ? "on" : "off (steps pass on)"}
            {consumer.last_error && <> · last error: {consumer.last_error}</>}
          </p>
          <p className="m-0">
            Every decision is in <a className="text-[var(--accent)] hover:underline" href="#ai-approver-decisions">Logs → AI Approver Decisions</a>.
          </p>
        </CardBody>
      </Card>
    </div>
  );
}

/** The AI approver as its own view (`#ai-approver`, below Approvals in the sidebar). */
export function AiApproverView({ me }: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <AiApproverPage me={me} />
    </PageLayout>
  );
}
