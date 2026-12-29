// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { TabContent, Tabs } from "../../components/ui/Tabs";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import { pilotHref, PILOT_WINDOW } from "../../lib/pilot";
import type { RoutePageProps } from "../../router/routes";

interface TaskHealth {
  task: "writer" | "processor" | "actions" | "ai";
  last_run_ms: number;
  last_duration_ms: number;
  history: [number, number][];
  runs: number;
  processed: number;
  in_flight: number;
  last_error: string;
  last_error_ms: number;
  restarts: number;
}

export interface PipelineStatus {
  processor: { enabled: boolean };
  queued: number;
  waiting_alerts: number;
  dead: { id: number; source: string; received_ms: number; tries: number; error: string }[];
  in_flight: { id: number; incident_id: number; response: string; kind: string; status: string; ref: string; started_ms: number }[];
  health: {
    tasks: TaskHealth[];
    warnings: { key: string; since_ms: number; text: string }[];
    writer_capacity: number;
    watchdog_sec: number;
  };
  settings: Record<string, unknown>;
}

interface RuleAction {
  kind: string;
  subject?: string;
  run_as?: string;
  role?: string;
  run_max?: string;
  refused_now?: string;
}

export interface PipelineHarness {
  intake: {
    channels: string[];
    sources: { name: string; channel: string; adapter: string; overrides: Record<string, unknown>; config: { url?: string; signed?: boolean }; last_ms: number }[];
    rate_per_sec: number;
    rate_burst: number;
    queue_max: number;
    body_max_kb: number;
    commit_ms: number;
    retry_max: number;
  };
  adapters: { fingerprint_by: string[] };
  grouping: {
    tick_sec: number;
    session_gap_min: number;
    session_max_hours: number;
    reopen_min: number;
    open_level: string;
    min_count: number;
    rules: { name: string; enabled: boolean; version: number; catch_all: boolean; summary: string }[];
  };
  responses: { processor_on: boolean; rules: { name: string; enabled: boolean; version: number; when: unknown; acts: RuleAction[] }[] };
  actions: { flow_max: number; ai_max: number; ai_timeout_sec: number; ai_session_hours: number; raw_keep_days: number; incident_keep_days: number };
}

interface TraceStage {
  stage: string;
  ok: boolean;
  text: string;
  data: Record<string, unknown> | null;
}

const TASK_LABELS: Record<TaskHealth["task"], string> = {
  writer: "Queue writer",
  processor: "Processor tick",
  actions: "Alert actions loop",
  ai: "AI starts",
};

/** A small duration chart of the last runs (ms per run). */
export function Sparkline({ points, label }: { points: [number, number][]; label: string }) {
  if (points.length < 2) return <span className="text-xs text-[var(--text-muted)]">-</span>;
  const w = 120;
  const h = 28;
  const max = Math.max(1, ...points.map((p) => p[1]));
  const d = points
    .map((p, i) => `${i === 0 ? "M" : "L"}${((i / (points.length - 1)) * w).toFixed(1)},${(h - (p[1] / max) * (h - 2) - 1).toFixed(1)}`)
    .join(" ");
  return (
    <svg width={w} height={h} role="img" aria-label={label} className="text-[var(--accent)]">
      <path d={d} fill="none" stroke="currentColor" strokeWidth={1.5} />
    </svg>
  );
}

function Kv({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-3 gap-y-1 text-xs m-0">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-[var(--text-muted)]">{k}</dt>
          <dd className="m-0 [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function AdapterTest({ sources }: { sources: string[] }) {
  const [source, setSource] = useState(sources[0] ?? "");
  const [body, setBody] = useState("{}");
  const [out, setOut] = useState<string>("");
  const [error, setError] = useState("");
  async function run() {
    setError("");
    setOut("");
    try {
      const v = await api.post<unknown>("/api/event-adapters/test", { source, body: JSON.parse(body) });
      setOut(JSON.stringify(v, null, 2));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-end gap-2">
        <div>
          <Label htmlFor="pl-test-source">Source</Label>
          <Select id="pl-test-source" value={source} onChange={(e) => setSource(e.target.value)}>
            {sources.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </div>
        <Button size="sm" onClick={() => void run()} disabled={!source}>Test a sample body</Button>
      </div>
      <Textarea aria-label="Sample body" rows={4} value={body} onChange={(e) => setBody(e.target.value)} className="font-mono text-xs" />
      <FieldError message={error} />
      {out && <pre className="m-0 max-h-72 overflow-auto rounded bg-[var(--bg-surface-2)] p-2 text-xs" data-testid="adapter-test-result">{out}</pre>}
    </div>
  );
}

function HarnessTab({ h }: { h: PipelineHarness }) {
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>1. Intake</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">A channel stores each event and answers 202; nothing is parsed yet.</p>
          </div>
          <a className="text-xs text-[var(--accent)]" href="#settings/event">Event sources →</a>
        </CardHeader>
        <CardBody className="space-y-3">
          <Kv rows={[
            ["Channels", h.intake.channels.join(", ")],
            ["Rate per source", `${h.intake.rate_per_sec}/s, burst ${h.intake.rate_burst}`],
            ["Queue max", h.intake.queue_max],
            ["Body max", `${h.intake.body_max_kb} KB`],
            ["Group commit", `${h.intake.commit_ms} ms`],
            ["Adapter retries", `${h.intake.retry_max}, then dead`],
          ]} />
          <div className="overflow-x-auto" role="region" aria-label="Event sources" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>Source</th><th>Channel</th><th>Token</th><th>HMAC signature</th><th>Last event</th></tr></thead>
              <tbody>
                {h.intake.sources.map((s) => (
                  <tr key={s.name}>
                    <td className="font-mono text-xs">{s.name}</td>
                    <td>{s.channel}</td>
                    <td>{s.channel === "webhook" ? <Badge tone="ok">required</Badge> : "built-in"}</td>
                    <td>{s.config?.signed ? <Badge tone="ok">on</Badge> : <Badge tone="neutral">off</Badge>}</td>
                    <td>{s.last_ms ? ago(s.last_ms) : "never"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>2. Adapters</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">Each source's adapter turns an event into alerts with a fingerprint; the host's VIRCA action group is added.</p>
          </div>
          <a className="text-xs text-[var(--accent)]" href="#settings/event">Adapters →</a>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="overflow-x-auto" role="region" aria-label="Adapters" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>Source</th><th>Adapter</th><th>Fingerprint by</th></tr></thead>
              <tbody>
                {h.intake.sources.map((s) => {
                  const ov = s.overrides as { fingerprint_by?: string[] };
                  return (
                    <tr key={s.name}>
                      <td className="font-mono text-xs">{s.name}</td>
                      <td>{s.adapter}</td>
                      <td>{(ov.fingerprint_by?.length ? ov.fingerprint_by : h.adapters.fingerprint_by).join(", ")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <AdapterTest sources={h.intake.sources.filter((s) => s.channel === "webhook").map((s) => s.name)} />
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>3. Grouping</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">The first grouping rule that matches takes the alert; alerts with the same rule and by values join one session, which opens an incident when it reaches the open level and count.</p>
          </div>
          <a className="text-xs text-[var(--accent)]" href="#settings/incidentrules">Grouping rules →</a>
        </CardHeader>
        <CardBody className="space-y-3">
          <Kv rows={[
            ["Session", `ends after ${h.grouping.session_gap_min} min without alerts, at most ${h.grouping.session_max_hours} h (unless a rule sets its own)`],
            ["Reopen", `an incident closed automatically reopens within ${h.grouping.reopen_min} min`],
            ["Open level", h.grouping.open_level],
            ["Min count", h.grouping.min_count],
            ["Processor tick", `${h.grouping.tick_sec} s`],
          ]} />
          <div className="overflow-x-auto" role="region" aria-label="Grouping rules" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>#</th><th>Rule</th><th>Definition</th></tr></thead>
              <tbody>
                {h.grouping.rules.map((r, i) => (
                  <tr key={r.name}>
                    <td>{i + 1}</td>
                    <td className={`font-mono text-xs ${r.enabled ? "" : "line-through"}`}>{r.name} v{r.version}{r.catch_all ? " (catch-all)" : ""}</td>
                    <td className="font-mono text-xs">{r.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>4. Responses</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Processor {h.responses.processor_on ? "on" : "off"}. The first response rule that matches runs; book, flow and AI steps act as their Run-as token and are refused above its level.
            </p>
          </div>
          <a className="text-xs text-[var(--accent)]" href="#settings/incidentrules">Incident rules →</a>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Response rules" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>#</th><th>Rule</th><th>Step</th><th>Run as</th><th>Runs up to</th><th>Now</th></tr></thead>
              <tbody>
                {h.responses.rules.flatMap((r, i) =>
                  r.acts.map((a, j) => (
                    <tr key={`${r.name}-${j}`}>
                      <td>{j === 0 ? i + 1 : ""}</td>
                      <td className="font-mono text-xs">{j === 0 ? r.name : ""}</td>
                      <td>{a.kind}{a.subject ? `: ${a.subject}` : ""}</td>
                      <td>{a.run_as ? `${a.run_as} (${a.role || "?"})` : "-"}</td>
                      <td>{a.run_as ? a.run_max || "nothing" : "-"}</td>
                      <td>{a.refused_now ? <span className="text-[var(--danger)]">{a.refused_now}</span> : a.run_as ? "fits" : "-"}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>5. Actions</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">How many flow and AI actions run at once, and for how long.</p>
          </div>
        </CardHeader>
        <CardBody>
          <Kv rows={[
            ["Flows at once", h.actions.flow_max],
            ["AI at once", h.actions.ai_max],
            ["AI timeout", `${h.actions.ai_timeout_sec} s`],
            ["AI session", `${h.actions.ai_session_hours} h per incident name and key`],
            ["Kept", `raw events ${h.actions.raw_keep_days} d, incidents ${h.actions.incident_keep_days} d`],
          ]} />
        </CardBody>
      </Card>
    </div>
  );
}

function TasksTab({ st, canReprocess }: { st: PipelineStatus; canReprocess: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [error, setError] = useState("");
  async function reprocess(id?: number) {
    setError("");
    try {
      await api.post(id === undefined ? "/api/event-dead/reprocess" : `/api/event-dead/${id}/reprocess`, {});
      toast.push("Back in the queue.", "ok");
      void qc.invalidateQueries({ queryKey: ["incident-pipeline"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <div className="virca-sections">
      {st.health.warnings.length > 0 && (
        <Card>
          <CardHeader><CardTitle>Watchdog warnings</CardTitle></CardHeader>
          <CardBody className="space-y-1">
            {st.health.warnings.map((w) => (
              <p key={w.key} className="m-0 text-xs" role="alert">
                <Badge tone="warn">{w.key}</Badge> {w.text} <span className="text-[var(--text-muted)]">since {ago(w.since_ms)}</span>
              </p>
            ))}
          </CardBody>
        </Card>
      )}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Tasks</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Processor {st.processor.enabled ? "on" : "off"} · {st.queued} queued · {st.waiting_alerts} alerts waiting ·
              the watchdog checks every {st.health.watchdog_sec} s.
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Pipeline tasks" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>Task</th><th>Last run</th><th>Took</th><th>Recent</th><th>Runs</th><th>Handled</th><th>In flight</th><th>Restarts</th><th>Last error</th></tr></thead>
              <tbody>
                {st.health.tasks.map((t) => (
                  <tr key={t.task}>
                    <td>{TASK_LABELS[t.task] ?? t.task}</td>
                    <td>{t.last_run_ms ? ago(t.last_run_ms) : "never"}</td>
                    <td>{t.last_duration_ms} ms</td>
                    <td><Sparkline points={t.history} label={`${t.task} durations`} /></td>
                    <td>{t.runs}</td>
                    <td>{t.processed}</td>
                    <td>{t.task === "writer" && st.health.writer_capacity ? `${t.in_flight} / ${st.health.writer_capacity}` : t.in_flight}</td>
                    <td>{t.restarts > 0 ? <Badge tone="warn">{t.restarts}</Badge> : 0}</td>
                    <td className="[overflow-wrap:anywhere]">{t.last_error ? `${t.last_error} (${ago(t.last_error_ms)})` : "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader><CardTitle>Actions in flight ({st.in_flight.length})</CardTitle></CardHeader>
        <CardBody className="p-0">
          {st.in_flight.length === 0 ? (
            <p className="m-3 text-xs text-[var(--text-muted)]">None.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="Actions in flight" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Incident</th><th>Response</th><th>Kind</th><th>Status</th><th>Since</th></tr></thead>
                <tbody>
                  {st.in_flight.map((a) => (
                    <tr key={a.id}>
                      <td><a href={`#incidents/${a.incident_id}`}>#{a.incident_id}</a></td>
                      <td className="font-mono text-xs">{a.response}</td>
                      <td>{a.kind}</td>
                      <td>{a.status}</td>
                      <td>{a.started_ms ? ago(a.started_ms) : "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Dead events ({st.dead.length})</CardTitle>
          {canReprocess && st.dead.length > 0 && <Button size="sm" onClick={() => void reprocess()}>Reprocess all</Button>}
        </CardHeader>
        <CardBody className="p-0">
          <FieldError message={error} />
          {st.dead.length === 0 ? (
            <p className="m-3 text-xs text-[var(--text-muted)]">None.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="Dead events" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Event</th><th>Source</th><th>Received</th><th>Tries</th><th>Error</th><th /></tr></thead>
                <tbody>
                  {st.dead.map((d) => (
                    <tr key={d.id}>
                      <td>#{d.id}</td>
                      <td>{d.source}</td>
                      <td>{when(d.received_ms)}</td>
                      <td>{d.tries}</td>
                      <td className="[overflow-wrap:anywhere]">{d.error}</td>
                      <td className="text-right">
                        {canReprocess && <Button size="sm" variant="ghost" onClick={() => void reprocess(d.id)}>Reprocess</Button>}
                      </td>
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

function TraceTab() {
  const [by, setBy] = useState<"event" | "alert" | "incident">("incident");
  const [id, setId] = useState("");
  const [stages, setStages] = useState<TraceStage[] | null>(null);
  const [error, setError] = useState("");
  async function look() {
    setError("");
    setStages(null);
    try {
      const v = await api.get<{ stages: TraceStage[] }>(`/api/incident-pipeline/trace?${by}=${encodeURIComponent(id.trim())}`);
      setStages(v.stages);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Trace</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            Follow one event, alert or incident through the stages: received, adapter, grouping, incident (or why none
            opened), responses and actions.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void look();
          }}
        >
          <div>
            <Label htmlFor="pl-trace-by">By</Label>
            <Select id="pl-trace-by" value={by} onChange={(e) => setBy(e.target.value as typeof by)}>
              <option value="incident">Incident id</option>
              <option value="event">Event id</option>
              <option value="alert">Alert id</option>
            </Select>
          </div>
          <div>
            <Label htmlFor="pl-trace-id">Id</Label>
            <Input id="pl-trace-id" inputMode="numeric" value={id} onChange={(e) => setId(e.target.value)} />
          </div>
          <Button type="submit" variant="primary" disabled={!/^\d+$/.test(id.trim())}>Trace</Button>
        </form>
        <FieldError message={error} />
        {stages && (
          <ol className="m-0 space-y-2 pl-0 list-none" aria-label="Trace stages">
            {stages.map((s, i) => (
              <li key={i} className="rounded border border-[var(--border-default)] p-2 text-xs">
                <div className="flex items-center gap-2">
                  <Badge tone={s.ok ? "ok" : "warn"}>{s.stage}</Badge>
                  <span className="[overflow-wrap:anywhere]">{s.text}</span>
                </div>
                {s.stage === "actions" && Array.isArray((s.data as { actions?: unknown[] } | null)?.actions) && (
                  <ul className="mt-1 mb-0 pl-4">
                    {((s.data as { actions: { id: number; kind: string; status: string; result: string; link: string }[] }).actions).map((a) => (
                      <li key={a.id}>
                        {a.kind} · {a.status}
                        {a.result ? `: ${a.result}` : ""}{" "}
                        {a.link && (
                          <a
                            href={a.link.startsWith("pilot:") ? pilotHref(a.link.slice(6)) : a.link}
                            target={a.link.startsWith("pilot:") ? PILOT_WINDOW : undefined}
                          >
                            {a.kind === "ai" ? "AI trace" : a.link.includes("approval") ? "approval" : "run"}
                          </a>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            ))}
          </ol>
        )}
      </CardBody>
    </Card>
  );
}

/** The incident pipeline: what each stage does, how its tasks are doing, and one event's way through it. */
export function IncidentPipelinePage({ me }: RoutePageProps) {
  const [tab, setTab] = useState("tasks");
  const canView = me.permissions.includes("incident.view");
  const statusQ = useQuery({
    queryKey: ["incident-pipeline", "status"],
    queryFn: () => api.get<PipelineStatus>("/api/incident-status"),
    enabled: canView,
    refetchInterval: 10_000,
  });
  const harnessQ = useQuery({
    queryKey: ["incident-pipeline", "harness"],
    queryFn: () => api.get<PipelineHarness>("/api/incident-pipeline/harness"),
    enabled: canView,
  });
  if (!canView) {
    return <PageLayout archetype="fluid"><EmptyState title="Access denied" description="Needs incident.view." /></PageLayout>;
  }
  const err = statusQ.error ?? harnessQ.error;
  return (
    <PageLayout archetype="fluid">
      <div className="virca-sections">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Incident pipeline</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                Event → adapter → alert → grouping → incident → responses → actions. Four background tasks move events along:
                the queue writer, the processor tick, the alert actions loop and the AI starts.
              </p>
            </div>
            <a className="text-xs text-[var(--accent)]" href="#incidents">Incidents →</a>
          </CardHeader>
        </Card>
        {err ? (
          <ErrorNotice onRetry={() => { void statusQ.refetch(); void harnessQ.refetch(); }}>{err.message}</ErrorNotice>
        ) : !statusQ.data || !harnessQ.data ? (
          <Skeleton className="h-64 w-full" />
        ) : (
          <Tabs
            value={tab}
            onValueChange={setTab}
            items={[
              { value: "tasks", label: "Tasks" },
              { value: "harness", label: "Harness" },
              { value: "trace", label: "Trace" },
            ]}
          >
            <TabContent value="tasks" className="mt-3"><TasksTab st={statusQ.data} canReprocess={me.permissions.includes("event.manage")} /></TabContent>
            <TabContent value="harness" className="mt-3"><HarnessTab h={harnessQ.data} /></TabContent>
            <TabContent value="trace" className="mt-3"><TraceTab /></TabContent>
          </Tabs>
        )}
      </div>
    </PageLayout>
  );
}
