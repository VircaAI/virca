// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { Input, Label, Select } from "../../components/ui/Input";
import { Switch } from "../../components/ui/Switch";
import { useToast } from "../../components/ui/Toast";
import type { RoutePageProps } from "../../router/routes";

export type Stage = "shadow" | "investigate" | "propose" | "autonomous";

export interface Policy {
  run_as: string;
  stage: Stage;
  auto: { trusted_playbooks_only: boolean; agent_written_books: boolean; multi_host_flows: boolean };
  quiet_hours: string;
  max_actions: number;
  plan_budget: number;
  notify: { targets: string[]; level: string };
  /** Default row only: promote soft guides in shadow without a person when they pass (D20). */
  auto_promote_guides?: boolean;
}

export interface PolicyRow {
  group: string;
  policy: Policy;
  from: string;
  version: number;
  run_as_effective: string;
}

const STAGE_TEXT: Record<Stage, string> = {
  shadow: "judges and plans only, recorded; clusters open incidents by the fixed key and nothing acts",
  investigate: "forms incidents and investigates; nothing acts",
  propose: "plans the response, runs what the auto scope allows, the rest goes for approval",
  autonomous: "as propose, and trusted playbooks run without a person",
};

export function stageTone(s: string) {
  return s === "autonomous" ? "major" : s === "propose" ? "warn" : s === "investigate" ? "info" : "neutral";
}

const list = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);

function PolicyEditor({ row, canEdit }: { row: PolicyRow; canEdit: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const own = row.from === row.group;
  const [p, setP] = useState<Policy>(row.policy);
  const [targets, setTargets] = useState(row.policy.notify.targets.join(", "));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const label = row.group === "*" ? "Default (every group without its own)" : row.group;
  const act = async (f: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setError(null);
    try {
      await f();
      await qc.invalidateQueries({ queryKey: ["incident-policy"] });
      toast.push(done, "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const save = () =>
    act(
      () =>
        api.put(`/api/incident-agent/policy/${encodeURIComponent(row.group)}`, {
          policy: { ...p, notify: { ...p.notify, targets: list(targets) } },
          version: own ? row.version : 0,
        }),
      "Execution rules saved.",
    );
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="font-mono">{label}</CardTitle>
          <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
            {own ? `Its own rules (v${row.version})` : `Uses ${row.from === "*" ? "the default row" : "the built-in default"}`} · acts
            as <span className="font-mono">{row.run_as_effective || "nobody (set a Run as)"}</span>
          </p>
        </div>
        <Badge tone={stageTone(p.stage)}>{p.stage}</Badge>
      </CardHeader>
      <CardBody className="space-y-3 text-sm">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <Label htmlFor={`stage-${row.group}`}>Stage</Label>
            <Select id={`stage-${row.group}`} value={p.stage} disabled={!canEdit} onChange={(e) => setP({ ...p, stage: e.target.value as Stage })}>
              {(Object.keys(STAGE_TEXT) as Stage[]).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">{STAGE_TEXT[p.stage]}</p>
          </div>
          <div>
            <Label htmlFor={`runas-${row.group}`}>Run as (MCP token)</Label>
            <Input id={`runas-${row.group}`} value={p.run_as} disabled={!canEdit} placeholder="empty: the agent's Run as" onChange={(e) => setP({ ...p, run_as: e.target.value })} />
          </div>
          <div>
            <Label htmlFor={`quiet-${row.group}`}>Quiet hours (no actions)</Label>
            <Input id={`quiet-${row.group}`} value={p.quiet_hours} disabled={!canEdit} placeholder="22:00-06:00" onChange={(e) => setP({ ...p, quiet_hours: e.target.value })} />
          </div>
          <div>
            <Label htmlFor={`max-${row.group}`}>Actions per incident</Label>
            <Input id={`max-${row.group}`} type="number" min={1} max={50} value={p.max_actions} disabled={!canEdit} onChange={(e) => setP({ ...p, max_actions: Number(e.target.value) })} />
          </div>
          <div>
            <Label htmlFor={`budget-${row.group}`}>Agent runs per incident</Label>
            <Input id={`budget-${row.group}`} type="number" min={1} max={20} value={p.plan_budget} disabled={!canEdit} onChange={(e) => setP({ ...p, plan_budget: Number(e.target.value) })} />
          </div>
          <div>
            <Label htmlFor={`notify-${row.group}`}>Notify (destinations, level)</Label>
            <div className="flex gap-2">
              <Input id={`notify-${row.group}`} value={targets} disabled={!canEdit} placeholder="oncall, ops-channel" onChange={(e) => setTargets(e.target.value)} />
              <Select aria-label={`Notify level ${row.group}`} value={p.notify.level || "warning"} disabled={!canEdit} onChange={(e) => setP({ ...p, notify: { ...p.notify, level: e.target.value } })} className="w-auto">
                {["info", "warning", "critical"].map((l) => (
                  <option key={l} value={l}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
          </div>
        </div>
        <div className="space-y-1">
          <div className="text-xs font-semibold text-[var(--text-muted)]">Runs without a person (auto scope)</div>
          <div className="flex flex-wrap gap-4">
            <Switch label="Only trusted playbooks" checked={p.auto.trusted_playbooks_only} disabled={!canEdit} onChange={(v) => setP({ ...p, auto: { ...p.auto, trusted_playbooks_only: v } })} />
            <span className="text-xs">Only trusted playbooks</span>
            <Switch label="ActionBooks the agent wrote" checked={p.auto.agent_written_books} disabled={!canEdit} onChange={(v) => setP({ ...p, auto: { ...p.auto, agent_written_books: v } })} />
            <span className="text-xs">ActionBooks the agent wrote</span>
            <Switch label="ActionFlows on several hosts" checked={p.auto.multi_host_flows} disabled={!canEdit} onChange={(v) => setP({ ...p, auto: { ...p.auto, multi_host_flows: v } })} />
            <span className="text-xs">ActionFlows on several hosts</span>
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Whatever is allowed here, nothing above the Run-as level on the group runs: it is refused, never queued.
          </p>
        </div>
        {row.group === "*" && (
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Switch
                label="Promote soft guides automatically"
                checked={!!p.auto_promote_guides}
                disabled={!canEdit}
                onChange={(v) => setP({ ...p, auto_promote_guides: v })}
              />
              <span className="text-xs">Promote soft guides automatically</span>
            </div>
            <p className="m-0 text-xs text-[var(--text-muted)]">
              Off by default. When on, a proposed soft guide in shadow becomes active without a person once its live replay eval passed,
              5 candidate incidents are judged with some better, none worse and none harmful. A promoted guide whose score drops is rolled
              back either way.
            </p>
          </div>
        )}
        {canEdit && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={busy} onClick={() => void save()}>
              Save
            </Button>
            {own && row.group !== "*" && (
              <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act(() => api.del(`/api/incident-agent/policy/${encodeURIComponent(row.group)}`), "Back to the default.")}>
                Use the default
              </Button>
            )}
          </div>
        )}
        {error && <ErrorNotice>{error}</ErrorNotice>}
      </CardBody>
    </Card>
  );
}

/** Admin → Execution rules: per action group, who the incident agent acts as and how far it goes. */
export function ExecutionRulesPage({ me }: RoutePageProps) {
  const canView = me.permissions.includes("incident.view");
  const q = useQuery({
    queryKey: ["incident-policy"],
    queryFn: () => api.get<{ rows: PolicyRow[]; can_edit: boolean }>("/api/incident-agent/policy"),
    enabled: canView,
  });
  if (!canView) {
    return <PageLayout archetype="fluid"><EmptyState title="Access denied" description="Needs incident.view." /></PageLayout>;
  }
  return (
    <PageLayout archetype="fluid">
      <div className="virca-sections">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Execution rules</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                Per action group: who the incident agent acts as, how far it goes, and what may run without a person. A group without its
                own rules uses the default. Changing them needs incident.policy.
              </p>
            </div>
            <a className="text-xs text-[var(--accent)]" href="#incident-guide">Incident guide →</a>
          </CardHeader>
        </Card>
        {q.error && <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>}
        {!q.data ? <Skeleton className="h-40" /> : q.data.rows.map((r) => <PolicyEditor key={`${r.group}:${r.version}:${r.from}`} row={r} canEdit={q.data.can_edit} />)}
      </div>
    </PageLayout>
  );
}
