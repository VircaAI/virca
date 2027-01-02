// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, type BadgeTone } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { Input, Label, Select } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";
import type { RoutePageProps } from "../../router/routes";
import { EvolutionPanel } from "./EvolutionPanel";
import { stageTone } from "./ExecutionRulesPage";

export interface PlanStep {
  kind: string;
  name?: string;
  host?: string;
  params?: Record<string, unknown>;
  purpose?: string;
  verify?: string;
  /** When the agent responds for real: what the guide and execution rules allow, and why. */
  judgment?: { verdict: "auto" | "approval" | "forbidden" | "waiting_function"; reason: string };
  status?: string;
  /** The ask an approval step became. */
  ask?: number;
}

const VERDICT_TONE: Record<string, BadgeTone> = { auto: "ok", approval: "warn", forbidden: "danger", waiting_function: "info" };

/** How a shadow decision compares with what the fixed key did (from the decision log). */
export interface Agreement {
  exact: boolean;
  jaccard: number;
  both_empty?: boolean;
  shadow?: unknown;
  active?: unknown;
}

export interface AgentPlan {
  id: number;
  incident_id: number;
  version: number;
  mode: string;
  hypothesis: string;
  steps: PlanStep[];
  created_ms: number;
  trace_run_id: string;
  trace_ref: string;
  prompt_id: string;
  prompt_version: number;
  prompt_sha256: string;
  incident?: { title: string; max_severity: string; state: string };
  agreement?: Agreement | null;
}

export interface Formation {
  id: number;
  cluster_key: string;
  fingerprints: string[];
  decision: "open" | "merge" | "dismiss";
  target_incident: number;
  title: string;
  priority: number;
  reason: string;
  created_ms: number;
  trace_run_id: string;
  trace_ref: string;
  prompt_id: string;
  prompt_version: number;
  prompt_sha256: string;
  /** The cluster's latest judgment (only that one is compared with the fixed key). */
  latest?: boolean;
  agreement?: Agreement | null;
}

export interface StrategyInfo {
  stage: string;
  name: string;
  version: number;
  mode: "active" | "shadow";
  harness: { prompt_id?: string; prompt_version?: number; task_overlay_version?: number; prompt_sha256?: string };
  route: string;
  tool_profile: string;
  tools: string[];
}

export interface AgentSummary {
  strategies: StrategyInfo[];
  shadow: boolean;
  /** The Run as of the execution rules' default (`*`) row; a group's own row may name another. */
  run_as: string;
  max_per_day: number;
  form_max_per_day: number;
  today: number;
  form_today: number;
  can_manage: boolean;
  period_hours: number;
  counts: {
    incidents: number;
    runs: number;
    skipped: number;
    failed: number;
    plans: number;
    planned_incidents: number;
    compared: number;
    exact: number;
    both_empty: number;
    exact_rate: number;
    jaccard_avg: number;
  };
  formation: {
    runs: number;
    skipped: number;
    failed: number;
    clusters: number;
    open: number;
    merge: number;
    dismiss: number;
    compared: number;
    exact: number;
    exact_rate: number;
  };
  retro?: { runs: number; failed: number };
  groups?: { group: string; stage: string; from: string; plan_scope: string; quiet_now?: boolean }[];
  trend?: TrendDay[];
  weights?: { signal: string; weight: number }[];
  memory?: { cases: number; cases_period: number; verified: number; playbooks: number; feedback: Record<string, number> } | null;
}

export interface TrendDay {
  day: string;
  incidents?: number;
  formed_by_agent?: number;
  plans?: number;
  actions?: number;
  approvals?: number;
  scored?: number;
  score_avg?: number;
  plan_sha256?: string;
  harness_changed?: boolean;
}

export interface Playbook {
  id: number;
  kind: string;
  name: string;
  signature: string;
  success_count: number;
  fail_count: number;
  state: "draft" | "validated" | "trusted" | "retired";
  can_confirm: boolean;
  confirmed_by: string;
  state_note: string;
}

export interface IncidentCase {
  hypothesis: string;
  actions: { kind: string; name?: string; host?: string; ref?: string }[];
  outcome: string;
  verified: boolean;
  summary: string;
  lessons: string;
  updated_ms: number;
}

export interface FeedbackItem {
  kind: string;
  value: string;
  note: string;
  by: string;
  created_ms: number;
}

interface AgentRun {
  id: number;
  stage: "form" | "plan" | "retro";
  incident_id: number;
  cluster_key: string;
  trigger: string;
  status: string;
  who: string;
  note: string;
  created_ms: number;
  ended_ms: number;
}

export interface IncidentAgentPlans {
  plans: AgentPlan[];
  agreement: { plan_version: number; planned: string[]; actual: string[]; exact: boolean; jaccard: number; both_empty: boolean } | null;
  last_run: { status: string; note: string; created_ms: number } | null;
  formations: Formation[];
  case?: IncidentCase | null;
  feedback?: FeedbackItem[];
}

const PERIODS = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 24 * 7, label: "Last 7 days" },
  { hours: 24 * 30, label: "Last 30 days" },
];

const pct = (x: number) => `${Math.round(x * 100)}%`;

function stepText(s: PlanStep): string {
  return [s.kind, s.name, s.host ? `on ${s.host}` : ""].filter(Boolean).join(" ");
}

/** A plan's steps as a numbered list with purpose and how to check it. */
export function PlanSteps({ steps }: { steps: PlanStep[] }) {
  if (steps.length === 0) return <p className="m-0 text-xs text-[var(--text-muted)]">No steps: the agent would do nothing.</p>;
  return (
    <ol className="m-0 list-decimal space-y-1 pl-5 text-sm">
      {steps.map((s, i) => (
        <li key={i}>
          <span className="font-mono text-xs">{stepText(s)}</span>
          {s.judgment && (
            <Badge tone={VERDICT_TONE[s.judgment.verdict] ?? "neutral"} className="ml-1">
              {s.judgment.verdict.replace("_", " ")}
            </Badge>
          )}
          {s.status && <span className="ml-1 text-[11px] text-[var(--text-muted)]">{s.status}</span>}
          {s.ask && (
            <a className="ml-1 text-[11px] text-[var(--accent)] hover:underline" href={`#ask/${s.ask}`}>
              ask #{s.ask}
            </a>
          )}
          {s.judgment && <div className="text-xs text-[var(--text-muted)]">Why: {s.judgment.reason}</div>}
          {s.params && Object.keys(s.params).length > 0 && (
            <span className="ml-1 font-mono text-[11px] text-[var(--text-muted)]">{JSON.stringify(s.params)}</span>
          )}
          {s.purpose && <div className="text-xs text-[var(--text-muted)]">{s.purpose}</div>}
          {s.verify && <div className="text-xs text-[var(--text-muted)]">Verify: {s.verify}</div>}
        </li>
      ))}
    </ol>
  );
}

function TraceLink({ refId, permissions }: { refId: string; permissions: readonly string[] }) {
  if (!canOpenPilot(permissions)) return null;
  return (
    <a className="text-xs text-[var(--accent)] hover:underline" href={pilotHref(`#traces?ref=${encodeURIComponent(refId)}`)} target={PILOT_WINDOW}>
      Trace
    </a>
  );
}

function AgreementBadge({ a }: { a?: Agreement | null }) {
  if (!a) return <Badge>not compared</Badge>;
  if (a.exact) return <Badge tone="ok">matches the fixed key</Badge>;
  // A formation compares one decision: there is no partial overlap to show.
  if (typeof a.active === "string") return <Badge tone="warn">fixed key: {a.active}</Badge>;
  return <Badge tone="warn">overlap {pct(a.jaccard)}</Badge>;
}

const PRIORITY_TONE: Record<number, BadgeTone> = { 1: "danger", 2: "major", 3: "warn", 4: "info", 5: "neutral" };

export function PriorityBadge({ p }: { p: number }) {
  return <Badge tone={PRIORITY_TONE[p] ?? "neutral"}>P{p}</Badge>;
}

function decisionText(f: Formation): string {
  return f.decision === "merge" ? `merge into #${f.target_incident}` : f.decision;
}

/** One formation judgment: priority, decision, title, reason, how the fixed key compares. */
function FormationItem({ f, permissions }: { f: Formation; permissions: readonly string[] }) {
  return (
    <div className="space-y-1 rounded-lg border border-[var(--border-default)] p-3">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <PriorityBadge p={f.priority} />
        <Badge tone="info">{decisionText(f)}</Badge>
        <span className="font-semibold">{f.title || "(no title)"}</span>
        {f.latest === false ? <Badge>superseded</Badge> : <AgreementBadge a={f.agreement} />}
        <span className="text-[var(--text-muted)]">{ago(f.created_ms)}</span>
        <TraceLink refId={f.trace_ref} permissions={permissions} />
      </div>
      <p className="m-0 text-sm whitespace-pre-wrap">{f.reason}</p>
      <div className="font-mono text-[11px] text-[var(--text-muted)]">
        cluster {f.cluster_key} · {f.fingerprints.length} alert(s) · {f.prompt_id} v{f.prompt_version} · {f.prompt_sha256.slice(0, 12)}
      </div>
    </div>
  );
}

/** Good / bad / fixed for the agent's formation or plan, with a note, and the ratings so far. */
function RatingBar({ incidentId, target, feedback }: { incidentId: number; target: "formation" | "plan"; feedback?: FeedbackItem[] }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mine = (feedback ?? []).filter((f) => f.kind === "rating" && f.value.startsWith(`${target}:`));
  const rate = async (value: "good" | "bad" | "fixed") => {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/incidents/${incidentId}/agent-feedback`, { target, value, note });
      setNote("");
      await qc.invalidateQueries({ queryKey: ["incident-agent-plan", incidentId] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-1.5 border-t border-[var(--border-default)] pt-2">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-[var(--text-muted)]">Rate this {target}:</span>
        {(["good", "bad", "fixed"] as const).map((v) => (
          <Button key={v} size="sm" variant="secondary" disabled={busy} onClick={() => void rate(v)}>
            {v === "fixed" ? "I fixed it" : v === "good" ? "Good" : "Bad"}
          </Button>
        ))}
        <Input aria-label={`Note on the ${target}`} value={note} onChange={(e) => setNote(e.target.value)} placeholder="note (optional)" className="h-8 max-w-xs" />
      </div>
      {mine.length > 0 && (
        <ul className="m-0 list-none space-y-0.5 p-0 text-xs text-[var(--text-muted)]">
          {mine.map((f, i) => (
            <li key={i}>
              {f.by}: {f.value.split(":")[1]}
              {f.note ? ` · ${f.note}` : ""} · {ago(f.created_ms)}
            </li>
          ))}
        </ul>
      )}
      {error && <ErrorNotice>{error}</ErrorNotice>}
    </div>
  );
}

function usePlans(incidentId: number) {
  return useQuery({
    queryKey: ["incident-agent-plan", incidentId],
    queryFn: () => api.get<IncidentAgentPlans>(`/api/incidents/${incidentId}/agent-plan`),
  });
}

/** The "Formation (shadow)" panel on an incident's detail page: how the agent judged the alerts
 * that ended up in it. Hidden when there is none. */
export function FormationPanel({ incidentId, permissions }: { incidentId: number; permissions: readonly string[] }) {
  const d = usePlans(incidentId).data;
  const list = Array.isArray(d?.formations) ? d.formations : [];
  if (list.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Formation (shadow)</CardTitle>
          <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
            How the incident agent judged the alerts that ended up in this incident. Shadow mode: no incident was changed.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-2">
        {list.map((f) => (
          <FormationItem key={f.id} f={f} permissions={permissions} />
        ))}
        <RatingBar incidentId={incidentId} target="formation" feedback={d?.feedback} />
      </CardBody>
    </Card>
  );
}

/** Stops the agent's running plan on the incident (its token stops working at once). */
function StopPlan({ incidentId }: { incidentId: number }) {
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <Button
        size="sm"
        variant="secondary"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await api.post(`/api/incidents/${incidentId}/agent-stop`, {});
            await qc.invalidateQueries({ queryKey: ["incident-agent-plan", incidentId] });
          } catch (e) {
            setError(e instanceof Error ? e.message : String(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        Stop the plan
      </Button>
      {error && <span className="text-xs text-[var(--warn-ink)]">{error}</span>}
    </span>
  );
}

/** The "Agent plan" panel on an incident's detail page. Hidden when the agent never ran. */
export function AgentPlanPanel({ incidentId, permissions }: { incidentId: number; permissions: readonly string[] }) {
  const d = usePlans(incidentId).data;
  if (!d || !Array.isArray(d.plans) || (d.plans.length === 0 && !d.last_run && !d.case)) return null;
  const latest = d.plans[0];
  const acting = latest?.mode === "active" || latest?.steps.some((s) => s.judgment);
  const running = d.last_run && ["queued", "running"].includes(d.last_run.status);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{acting ? "Agent plan" : "Agent plan (shadow)"}</CardTitle>
          <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
            {acting
              ? "The incident agent's response: each step is judged by the incident guide and the execution rules; only auto steps run, approval steps go to people."
              : "What the incident agent would do. Shadow mode: nothing here was run."}
          </p>
        </div>
        {acting && running && permissions.includes("incident.resolve") && <StopPlan incidentId={incidentId} />}
      </CardHeader>
      <CardBody className="space-y-3">
        {latest ? (
          <>
            <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
              <Badge tone="info">v{latest.version}</Badge>
              <span>{when(latest.created_ms)}</span>
              <span className="font-mono">
                {latest.prompt_id} v{latest.prompt_version} · {latest.prompt_sha256.slice(0, 12)}
              </span>
              <TraceLink refId={latest.trace_ref} permissions={permissions} />
            </div>
            <p className="m-0 text-sm whitespace-pre-wrap">{latest.hypothesis}</p>
            <PlanSteps steps={latest.steps} />
            {d.agreement && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <AgreementBadge a={d.agreement.plan_version === latest.version ? d.agreement : null} />
                <span className="text-[var(--text-muted)]">
                  plan: {d.agreement.planned.join(", ") || "none"} · rules ran: {d.agreement.actual.join(", ") || "none"}
                </span>
              </div>
            )}
            {d.plans.length > 1 && (
              <p className="m-0 text-xs text-[var(--text-muted)]">Earlier versions: {d.plans.slice(1).map((p) => `v${p.version}`).join(", ")}</p>
            )}
            {d.case && <CaseBlock c={d.case} />}
            <RatingBar incidentId={incidentId} target="plan" feedback={d.feedback} />
          </>
        ) : d.case ? (
          <CaseBlock c={d.case} />
        ) : (
          d.last_run && (
            <p className="m-0 text-sm text-[var(--text-muted)]">
              Last agent run {d.last_run.status}
              {d.last_run.note ? `: ${d.last_run.note}` : ""} ({ago(d.last_run.created_ms)})
            </p>
          )
        )}
      </CardBody>
    </Card>
  );
}

/** The agent's retrospective of the incident, as kept in its memory. */
function CaseBlock({ c }: { c: IncidentCase }) {
  return (
    <div className="space-y-1 rounded-lg border border-[var(--border-default)] p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-semibold">Case (retrospective)</span>
        <Badge tone={c.outcome === "recovered" ? "ok" : c.outcome === "unchanged" ? "warn" : "neutral"}>{c.outcome}</Badge>
        {c.verified && <Badge tone="ok">verified</Badge>}
        <span className="text-[var(--text-muted)]">{ago(c.updated_ms)}</span>
      </div>
      <p className="m-0 whitespace-pre-wrap">{c.summary}</p>
      {c.actions.length > 0 && (
        <div className="text-xs text-[var(--text-muted)]">
          Done: {c.actions.map((a) => [a.kind, a.name, a.host ? `on ${a.host}` : ""].filter(Boolean).join(" ")).join("; ")}
        </div>
      )}
      {c.lessons && <div className="text-xs">Next time: {c.lessons}</div>}
    </div>
  );
}

function SettingsBox({ s }: { s: AgentSummary }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [max, setMax] = useState(String(s.max_per_day));
  const [formMax, setFormMax] = useState(String(s.form_max_per_day));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const save = async (shadow?: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await api.put("/api/incident-agent/settings", { shadow, max_per_day: Number(max), form_max_per_day: Number(formMax) });
      await qc.invalidateQueries({ queryKey: ["incident-agent"] });
      toast.push("Saved.", "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2 rounded-lg border border-[var(--border-default)] p-3">
      <div className="grid gap-2 sm:grid-cols-2">
        <div>
          <Label htmlFor="agent-form-max">Formation runs per day</Label>
          <Input id="agent-form-max" type="number" min={0} value={formMax} onChange={(e) => setFormMax(e.target.value)} />
        </div>
        <div>
          <Label htmlFor="agent-max">Plan runs per day</Label>
          <Input id="agent-max" type="number" min={0} value={max} onChange={(e) => setMax(e.target.value)} />
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => save()}>
          Save
        </Button>
        <Button size="sm" disabled={busy} onClick={() => save(!s.shadow)}>
          {s.shadow ? "Turn shadow off" : "Turn shadow on"}
        </Button>
      </div>
      <p className="m-0 text-xs text-[var(--text-muted)]">
        Who the agent acts as is each group&apos;s Run as in the <a href="#incident-policy">execution rules</a> (else the default row&apos;s). In shadow
        it acts read-only whatever the token&apos;s role allows.
      </p>
      {error && <ErrorNotice>{error}</ErrorNotice>}
    </div>
  );
}

const PLAYBOOK_TONE: Record<Playbook["state"], BadgeTone> = { draft: "neutral", validated: "info", trusted: "ok", retired: "warn" };

/** The outcome score per day (bars) with markers where the plan harness changed, and the weights. */
function ScoreTrend({ days, weights }: { days: TrendDay[]; weights: { signal: string; weight: number }[] }) {
  const scored = days.filter((d) => (d.scored ?? 0) > 0);
  const max = Math.max(1, ...scored.map((d) => Math.abs(d.score_avg ?? 0)));
  return (
    <div className="space-y-2">
      {scored.length === 0 ? (
        <p className="m-0 text-xs text-[var(--text-muted)]">No scored incidents yet: a score is kept when the agent worked on an incident and it closed.</p>
      ) : (
        <div className="flex items-end gap-1" role="img" aria-label="outcome score per day">
          {days.map((d) => {
            const v = d.score_avg ?? 0;
            return (
              <div key={d.day} className="flex flex-col items-center gap-0.5" title={`${d.day}: ${v.toFixed(1)} over ${d.scored ?? 0} incident(s)`}>
                {d.harness_changed && <span className="text-[9px] text-[var(--accent)]">▼ harness</span>}
                <div
                  className={v >= 0 ? "w-3 rounded-sm bg-[var(--ok)]" : "w-3 rounded-sm bg-[var(--major-ink)]"}
                  style={{ height: `${Math.max(2, (Math.abs(v) / max) * 48)}px`, opacity: d.scored ? 1 : 0.15 }}
                />
                <span className="text-[9px] text-[var(--text-muted)]">{d.day.slice(5)}</span>
              </div>
            );
          })}
        </div>
      )}
      <p className="m-0 text-[11px] text-[var(--text-muted)]">
        Weights (fixed in VIRCA, not by the agent): {weights.map((w) => `${w.signal} ${w.weight > 0 ? "+" : ""}${w.weight}`).join(" · ")}
      </p>
    </div>
  );
}

/** The agent's playbooks: draft → validated → trusted (a person confirms) → retired. */
function Playbooks() {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["incident-agent", "playbooks"],
    queryFn: () => api.get<{ playbooks: Playbook[]; trust_successes: number; can_confirm: boolean }>("/api/incident-agent/playbooks"),
  });
  const [error, setError] = useState<string | null>(null);
  const act = async (id: number, action: "confirm" | "retire") => {
    setError(null);
    try {
      await api.post(`/api/incident-agent/playbooks/${id}/${action}`, { note: "" });
      await qc.invalidateQueries({ queryKey: ["incident-agent", "playbooks"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  const list = q.data?.playbooks ?? [];
  if (list.length === 0) return <p className="m-0 text-xs text-[var(--text-muted)]">No playbooks yet: the agent files one when a retrospective records an ActionBook or ActionFlow that acted.</p>;
  return (
    <div className="space-y-1">
      <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-[var(--text-muted)]">
              <th className="p-2">Playbook</th>
              <th className="p-2">Symptom</th>
              <th className="p-2">Worked / failed</th>
              <th className="p-2">State</th>
              <th className="p-2" />
            </tr>
          </thead>
          <tbody>
            {list.map((p) => (
              <tr key={p.id} className="border-t border-[var(--border-default)]">
                <td className="p-2 font-mono">
                  {p.kind} {p.name}
                </td>
                <td className="p-2">{p.signature}</td>
                <td className="p-2">
                  {p.success_count} / {p.fail_count}
                </td>
                <td className="p-2">
                  <Badge tone={PLAYBOOK_TONE[p.state]}>{p.state}</Badge>
                  {p.state_note && <div className="text-[var(--text-muted)]">{p.state_note}</div>}
                </td>
                <td className="p-2 whitespace-nowrap">
                  {q.data?.can_confirm && p.can_confirm && (
                    <Button size="sm" onClick={() => void act(p.id, "confirm")}>
                      Confirm as trusted
                    </Button>
                  )}
                  {q.data?.can_confirm && p.state !== "retired" && (
                    <Button size="sm" variant="secondary" className="ml-1" onClick={() => void act(p.id, "retire")}>
                      Retire
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="m-0 text-[11px] text-[var(--text-muted)]">
        A validated playbook with {q.data?.trust_successes} successes and no failure can be confirmed by a person; in stage autonomous the agent may
        then run it without approval. A trusted playbook that fails retires by itself.
      </p>
      {error && <ErrorNotice>{error}</ErrorNotice>}
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="rounded-lg border border-[var(--border-default)] p-3">
      <div className="text-xs text-[var(--text-muted)]">{label}</div>
      <div className="text-xl font-semibold">{value}</div>
      {hint && <div className="text-[11px] text-[var(--text-muted)]">{hint}</div>}
    </div>
  );
}

/** Each stage's strategies: the active one does the work, shadows are recorded and compared. */
function StrategiesTable({ list }: { list: StrategyInfo[] }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left text-[var(--text-muted)]">
            <th className="p-2">Stage</th>
            <th className="p-2">Strategy</th>
            <th className="p-2">Mode</th>
            <th className="p-2">Harness</th>
            <th className="p-2">Route · tool profile</th>
          </tr>
        </thead>
        <tbody>
          {list.map((x) => (
            <tr key={`${x.stage}:${x.name}`} className="border-t border-[var(--border-default)] align-top">
              <td className="p-2">{x.stage}</td>
              <td className="p-2 font-mono">
                {x.name} v{x.version}
              </td>
              <td className="p-2">
                <Badge tone={x.mode === "active" ? "ok" : "info"}>{x.mode}</Badge>
              </td>
              <td className="p-2 font-mono">
                {x.harness.prompt_id ? (
                  <>
                    {x.harness.prompt_id} v{x.harness.prompt_version} · overlay v{x.harness.task_overlay_version}
                    <div className="text-[var(--text-muted)] break-all">{x.harness.prompt_sha256}</div>
                  </>
                ) : (
                  <span className="text-[var(--text-muted)]">-</span>
                )}
              </td>
              <td className="p-2">
                {x.route ? (
                  <>
                    <span className="font-mono">{x.route}</span> · <span className="font-mono">{x.tool_profile}</span>
                    <div className="text-[var(--text-muted)]">{x.tools.join(", ")}</div>
                  </>
                ) : (
                  <span className="text-[var(--text-muted)]">{x.mode === "active" ? "reads what the fixed key did" : "deterministic, no model"}</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function IncidentAgentPage({ me }: RoutePageProps) {
  const [hours, setHours] = useState(24 * 7);
  const perms = me.permissions;
  const canView = perms.includes("incident.view");
  const summaryQ = useQuery({
    queryKey: ["incident-agent", "summary", hours],
    queryFn: () => api.get<AgentSummary>(`/api/incident-agent/summary?hours=${hours}`),
    enabled: canView,
  });
  const feedQ = useQuery({
    queryKey: ["incident-agent", "feed", hours],
    queryFn: () =>
      api.get<{ plans: AgentPlan[]; formations: Formation[]; runs: AgentRun[] }>(`/api/incident-agent/feed?hours=${hours}`),
    enabled: canView,
  });
  const s = summaryQ.data;
  const feed = feedQ.data;
  if (!canView) {
    return <PageLayout archetype="fluid"><EmptyState title="Access denied" description="Needs incident.view." /></PageLayout>;
  }
  return (
    <PageLayout archetype="fluid">
      <div className="virca-sections">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Incident agent</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                The agent judges each alert cluster (open, merge or dismiss, with a priority) and plans each incident's response.
                Each group's stage (Execution rules) decides how far it goes: in shadow it only records, where it forms incidents the
                fixed key no longer opens them, and from propose on it acts within its plan's judgments.
              </p>
            </div>
            <Select aria-label="Period" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              {PERIODS.map((p) => (
                <option key={p.hours} value={p.hours}>
                  {p.label}
                </option>
              ))}
            </Select>
          </CardHeader>
        </Card>
        {summaryQ.error && <ErrorNotice onRetry={() => void summaryQ.refetch()}>{summaryQ.error.message}</ErrorNotice>}
        {!s ? (
          <Skeleton className="h-40" />
        ) : (
          <>
            <Card>
              <CardHeader>
                <CardTitle>Shadow mode</CardTitle>
              </CardHeader>
              <CardBody className="space-y-2 text-sm">
                <div className="flex flex-wrap items-center gap-3">
                  <Badge tone={s.shadow ? "ok" : "neutral"}>{s.shadow ? "on" : "off"}</Badge>
                  <span>
                    Default Run as: <span className="font-mono">{s.run_as || "not set"}</span>
                  </span>
                  <span>
                    Formation today: {s.form_today} / {s.form_max_per_day}
                  </span>
                  <span>
                    Plans today: {s.today} / {s.max_per_day}
                  </span>
                </div>
                {s.shadow && !s.run_as && (
                  <p className="m-0 text-xs text-[var(--warn-ink)]">
                    The default execution rules name no Run as: groups without their own Run as skip every judgment.{" "}
                    <a href="#incident-policy">Execution rules →</a>
                  </p>
                )}
                {s.can_manage && <SettingsBox key={`${s.max_per_day}:${s.form_max_per_day}`} s={s} />}
              </CardBody>
            </Card>
            {s.groups && s.groups.length > 0 && (
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>Groups</CardTitle>
                    <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">How far the agent goes in each action group and its plan scope.</p>
                  </div>
                  <div className="flex gap-3 text-xs">
                    <a className="text-[var(--accent)]" href="#incident-policy">Execution rules →</a>
                    <a className="text-[var(--accent)]" href="#incident-guide">Incident guide →</a>
                  </div>
                </CardHeader>
                <CardBody className="flex flex-wrap gap-2 text-xs">
                  {s.groups.map((g) => (
                    <span key={g.group} className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-default)] px-2 py-1">
                      <span className="font-mono">{g.group === "*" ? "default" : g.group}</span>
                      <Badge tone={stageTone(g.stage)}>{g.stage}</Badge>
                      <span className="text-[var(--text-muted)]">{g.plan_scope}</span>
                      {g.quiet_now && <Badge>quiet hours</Badge>}
                    </span>
                  ))}
                </CardBody>
              </Card>
            )}
            <Card>
              <CardHeader>
                <CardTitle>Strategies</CardTitle>
              </CardHeader>
              <CardBody>
                <StrategiesTable list={s.strategies} />
              </CardBody>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>{PERIODS.find((p) => p.hours === hours)?.label}</CardTitle>
              </CardHeader>
              <CardBody className="space-y-3">
                <div className="text-xs font-semibold text-[var(--text-muted)]">Formation</div>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                  <Stat label="Clusters judged" value={s.formation.clusters} hint={`${s.formation.failed} failed · ${s.formation.skipped} skipped`} />
                  <Stat label="Would open" value={s.formation.open} />
                  <Stat label="Would merge" value={s.formation.merge} />
                  <Stat label="Would dismiss" value={s.formation.dismiss} />
                  <Stat label="Compared with rules" value={s.formation.compared} />
                  <Stat label="Agreement" value={s.formation.compared > 0 ? pct(s.formation.exact_rate) : "-"} />
                </div>
                {s.memory && (
                  <>
                    <div className="text-xs font-semibold text-[var(--text-muted)]">Memory</div>
                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                      <Stat label="Cases" value={s.memory.cases} hint={`${s.memory.cases_period} in this period · ${s.memory.verified} verified`} />
                      <Stat label="Retrospectives" value={s.retro?.runs ?? 0} hint={`${s.retro?.failed ?? 0} failed`} />
                      <Stat label="Playbooks" value={s.memory.playbooks} hint="draft" />
                      <Stat
                        label="Feedback"
                        value={Object.values(s.memory.feedback).reduce((a, b) => a + b, 0)}
                        hint={Object.entries(s.memory.feedback)
                          .filter(([, n]) => n > 0)
                          .map(([k, n]) => `${k} ${n}`)
                          .join(" · ")}
                      />
                    </div>
                  </>
                )}
                <div className="text-xs font-semibold text-[var(--text-muted)]">Plans</div>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                  <Stat label="Incidents" value={s.counts.incidents} />
                  <Stat label="Plan runs" value={s.counts.runs} hint={`${s.counts.failed} failed · ${s.counts.skipped} skipped`} />
                  <Stat label="Shadow plans" value={s.counts.plans} hint={`${s.counts.planned_incidents} incidents`} />
                  <Stat label="Compared with rules" value={s.counts.compared} />
                  <Stat
                    label="Agreement (exact)"
                    value={s.counts.compared > 0 ? pct(s.counts.exact_rate) : "-"}
                    hint={s.counts.both_empty > 0 ? `${s.counts.both_empty} where neither acted` : undefined}
                  />
                  <Stat label="Overlap (Jaccard avg)" value={s.counts.compared > 0 ? pct(s.counts.jaccard_avg) : "-"} />
                </div>
              </CardBody>
            </Card>
          </>
        )}

        {s && (
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Learning</CardTitle>
                <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                  How the agent's work turned out (outcome score per incident, averaged per day) and the playbooks it built.
                </p>
              </div>
            </CardHeader>
            <CardBody className="space-y-3">
              <ScoreTrend days={s.trend ?? []} weights={s.weights ?? []} />
              <Playbooks />
            </CardBody>
          </Card>
        )}

        {s && (
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Harness evolution</CardTitle>
                <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                  Proposed changes to the agent's prompts and soft guides, waiting for review, and every version that ran.
                </p>
              </div>
            </CardHeader>
            <CardBody>
              <EvolutionPanel />
            </CardBody>
          </Card>
        )}

        {feedQ.error && <ErrorNotice onRetry={() => void feedQ.refetch()}>{feedQ.error.message}</ErrorNotice>}
        <Card>
          <CardHeader>
            <CardTitle>Formation decisions (by priority)</CardTitle>
          </CardHeader>
          <CardBody className="space-y-2">
            {feed && feed.formations.length === 0 && <EmptyState title="No formation decisions in this period" />}
            {feed?.formations.map((f) => (
              <FormationItem key={f.id} f={f} permissions={perms} />
            ))}
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Recent shadow plans</CardTitle>
          </CardHeader>
          <CardBody className="space-y-3">
            {feed && feed.plans.length === 0 && <EmptyState title="No shadow plans in this period" />}
            {feed?.plans.map((p) => (
              <div key={p.id} className="space-y-1.5 rounded-lg border border-[var(--border-default)] p-3">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <a className="font-semibold text-[var(--accent)] hover:underline" href={`#incidents/${p.incident_id}`}>
                    #{p.incident_id} {p.incident?.title}
                  </a>
                  <Badge tone="info">v{p.version}</Badge>
                  <AgreementBadge a={p.agreement} />
                  <span className="text-[var(--text-muted)]">{ago(p.created_ms)}</span>
                  <TraceLink refId={p.trace_ref} permissions={perms} />
                </div>
                <p className="m-0 text-sm">{p.hypothesis}</p>
                <PlanSteps steps={p.steps} />
              </div>
            ))}
            {feed && feed.runs.length > 0 && (
              <div className="space-y-1">
                <div className="text-xs font-semibold text-[var(--text-muted)]">Runs without a decision</div>
                {feed.runs.map((r) => (
                  <div key={r.id} className="text-xs">
                    {r.stage !== "form" ? (
                      <a className="text-[var(--accent)] hover:underline" href={`#incidents/${r.incident_id}`}>
                        {r.stage === "retro" ? "retrospective" : "plan"} #{r.incident_id}
                      </a>
                    ) : (
                      <span className="font-mono">form {r.cluster_key}</span>
                    )}{" "}
                    <Badge tone={r.status === "failed" ? "warn" : "neutral"}>{r.status}</Badge> {r.trigger} · {ago(r.created_ms)}
                    {r.note && <span className="text-[var(--text-muted)]"> · {r.note}</span>}
                  </div>
                ))}
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </PageLayout>
  );
}
