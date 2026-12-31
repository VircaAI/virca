// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, BookOpen, CheckCircle2, ExternalLink, RotateCcw } from "lucide-react";
import { Fragment, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Input } from "../../components/ui/Input";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { AiOffHint, isAiOff } from "../../components/ai/AiOffHint";

export interface IncidentMemberAlert {
  source: string;
  name: string;
  status?: string;
  severity: string;
  host: string;
  service?: string;
  summary?: string;
  description?: string;
  labels?: Record<string, string>;
}

export interface IncidentMember {
  alert: IncidentMemberAlert;
  count: number;
}

export interface IncidentActionResultObj {
  outcome?: string;
  summary?: string;
  actions?: Array<{ what?: string; fw_exid?: string; br_exid?: string }>;
  recommendations?: string[];
}

export interface IncidentActionRecord {
  id: number;
  /** The response rule that ran the step. */
  response: string;
  /** `do` or `on:<outcome>`. */
  phase: string;
  round: number;
  step: number;
  /** resolved, unchanged, failed or refused once it ended. */
  outcome?: string;
  kind: string;
  spec: unknown;
  status: string;
  ref: string;
  result: string | IncidentActionResultObj;
  created_ms: number;
  ended_ms: number;
}

export interface IncidentRunRecord {
  kind: string;
  id: string;
  name: string;
  version: number;
  host: string;
  status: string;
  started_ms: number;
  ended_ms: number;
  by: string;
  link: string;
}

export interface IncidentTimelineEntry {
  ms: number;
  kind: string;
  text: string;
}

export interface IncidentRawBody {
  id: number;
  source: string;
  received_ms: number;
  body: unknown;
}

/** One response rule running (or done) on an incident. */
export interface IncidentResponseRun {
  id: number;
  response: string;
  version: number;
  round: number;
  phase: string;
  outcome: string;
  state: string;
  created_ms: number;
  ended_ms: number;
}

export interface IncidentDetail {
  id: number;
  /** The grouping rule that made it. */
  name: string;
  group_key: string;
  by?: Record<string, string>;
  attrs?: Record<string, string>;
  grouping_version?: number;
  last_alert_ms?: number;
  session_open?: boolean;
  session_until_ms?: number;
  recurred?: number;
  /** `alerts` (grouped) or `incidents` (one sender incident, one VIRCA incident). */
  mode?: string;
  sender_key?: string;
  sender_url?: string;
  sender_state?: string;
  /** Acknowledged at the sender (shown only; responses go on). */
  ack_ms?: number;
  ack_by?: string;
  /** Its sender reopened it after we closed it: no automatic response any more. */
  held?: boolean;
  title: string;
  max_severity: string;
  count: number;
  opened: boolean;
  root_id: number;
  prev_id: number;
  next_id?: number;
  responses?: string[];
  response_runs?: IncidentResponseRun[];
  sources?: string[];
  members: IncidentMember[];
  timeline?: IncidentTimelineEntry[];
  actions?: IncidentActionRecord[];
  runs?: IncidentRunRecord[];
  raw?: IncidentRawBody[];
  created_ms: number;
  state?: "open" | "resolved";
  resolved_ms?: number;
  resolved_by?: string;
  resolved_note?: string;
}

/** Open or resolved (only for incidents that opened). */
export function IncidentStateBadge({ d }: { d: Pick<IncidentDetail, "opened" | "state"> }) {
  if (!d.opened) return null;
  return d.state === "resolved" ? <Badge tone="ok">resolved</Badge> : <Badge tone="warn">open</Badge>;
}

/** Close or reopen, with a note, for people with incident.resolve. */
function IncidentStateControl({ d, me }: { d: IncidentDetail; me: MeResponse }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!d.opened || !me.permissions.includes("incident.resolve")) return null;
  const resolved = d.state === "resolved";
  async function change() {
    setBusy(true);
    setError("");
    try {
      await api.post(`/api/incidents/${d.id}/${resolved ? "reopen" : "resolve"}`, { note });
      setNote("");
      await qc.invalidateQueries({ queryKey: ["incidents"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Input
        aria-label="Note"
        className="h-8 text-sm w-56"
        placeholder={resolved ? "Why reopen (optional)" : "Why it is resolved (optional)"}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        disabled={busy}
      />
      <Button size="sm" variant={resolved ? "secondary" : "primary"} onClick={() => void change()} disabled={busy}>
        {resolved ? <RotateCcw className="h-3.5 w-3.5" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
        {resolved ? "Reopen" : "Resolve"}
      </Button>
      {error && <FieldError message={error} />}
    </div>
  );
}

const UUID_RE = /^[0-9a-f-]{36}$/i;
const INLINE_REF_RE = /\b(?:(run|fw_exid|br_exid)\s+(\d{16})|approval_id\s+([0-9a-zA-Z_-]{8,}))\b/g;

function LinkedInlineText({ text }: { text: string }) {
  if (isAiOff(text)) return <AiOffHint />;
  const parts: Array<{ key: string; label: string; target?: string; prefix?: string }> = [];
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  INLINE_REF_RE.lastIndex = 0;
  while ((match = INLINE_REF_RE.exec(text)) !== null) {
    if (match.index > lastIdx) {
      parts.push({ key: `t-${lastIdx}`, label: text.slice(lastIdx, match.index) });
    }
    const kind = match[1] ?? "approval_id";
    const id = match[2] ?? match[3];
    const target =
      kind === "run" || kind === "fw_exid"
        ? `runs/flow/${encodeURIComponent(id)}`
        : kind === "br_exid"
          ? `runs/exec/${encodeURIComponent(id)}`
          : `approvals/${encodeURIComponent(id)}`;
    parts.push({
      key: `r-${match.index}`,
      prefix: `${kind} `,
      label: id,
      target,
    });
    lastIdx = match.index + match[0].length;
  }
  if (lastIdx < text.length) {
    parts.push({ key: `t-${lastIdx}`, label: text.slice(lastIdx) });
  }

  return (
    <>
      {parts.map((p) =>
        p.target ? (
          <Fragment key={p.key}>
            {p.prefix}
            <button
              type="button"
              className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
              onClick={() => navigate(p.target!)}
            >
              {p.label}
            </button>
          </Fragment>
        ) : (
          <Fragment key={p.key}>{p.label}</Fragment>
        ),
      )}
    </>
  );
}

export function IncidentDetailPage({ me, incidentId }: { me: MeResponse; incidentId: string }) {
  const canView = me.permissions.includes("incident.view");

  const detailQ = useQuery({
    queryKey: ["incidents", incidentId],
    queryFn: () => api.get<IncidentDetail>(`/api/incidents/${encodeURIComponent(incidentId)}`),
    enabled: canView && Boolean(incidentId),
  });

  if (!canView) {
    return (
      <PageLayout archetype="fluid">
        <EmptyState
          title="Access denied"
          description="You need the incident.view permission to view incidents."
        />
      </PageLayout>
    );
  }

  if (detailQ.isLoading) {
    return (
      <PageLayout archetype="fluid" className="space-y-4">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-56 w-full" />
      </PageLayout>
    );
  }

  const d = detailQ.data;
  if (detailQ.error || !d) {
    return (
      <PageLayout archetype="fluid">
        <Card>
          <CardBody className="space-y-3">
            <FieldError
              message={detailQ.error instanceof Error ? detailQ.error.message : "Incident not found."}
            />
            <Button size="sm" onClick={() => navigate("incidents")}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All incidents
            </Button>
          </CardBody>
        </Card>
      </PageLayout>
    );
  }

  const members = d.members ?? [];
  const actions = d.actions ?? [];
  const runs = d.runs ?? [];
  const timeline = d.timeline ?? [];
  const rawBodies = d.raw ?? [];

  return (
    <PageLayout archetype="fluid" className="space-y-4">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-base">Incident #{d.id}</CardTitle>
              <SeverityPill severity={d.max_severity} />
              {!d.opened && <Badge tone="neutral">recorded only</Badge>}
              <IncidentStateBadge d={d} />
            </div>
            {d.state === "resolved" && (
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                resolved by <strong>{d.resolved_by}</strong> · {when(d.resolved_ms ?? 0)}
                {d.resolved_note ? ` · ${d.resolved_note}` : ""}
              </p>
            )}
            <p className="mt-1 text-sm font-medium text-[var(--text-primary)] m-0">{d.title}</p>
            <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-[var(--text-muted)]">
              <Badge tone="neutral">{d.name}</Badge>
              {d.grouping_version ? <span>grouping v{d.grouping_version}</span> : null}
              {Object.entries(d.by ?? {}).map(([k, v]) => <span key={k} className="font-mono">{k}={v}</span>)}
              {Object.entries(d.attrs ?? {}).map(([k, v]) => <Badge key={k} tone="info">{k}: {v}</Badge>)}
              {(d.recurred ?? 0) > 0 && <Badge tone="warn">recurred ×{d.recurred}</Badge>}
              {d.mode === "incidents" && <Badge tone="neutral">incidents mode</Badge>}
              {(d.ack_ms ?? 0) > 0 && (
                <Badge tone="info">
                  acknowledged at sender{d.ack_by ? ` by ${d.ack_by}` : ""} · {when(d.ack_ms ?? 0)}
                </Badge>
              )}
              {d.held && <Badge tone="warn">automatic response held</Badge>}
            </div>
            {d.mode === "incidents" && d.sender_key && (
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0" data-testid="sender-incident">
                sender incident{" "}
                {d.sender_url ? (
                  <a className="font-mono text-[var(--accent)] hover:underline" href={d.sender_url} target="_blank" rel="noreferrer noopener">
                    {d.sender_key}
                  </a>
                ) : (
                  <span className="font-mono">{d.sender_key}</span>
                )}
                {d.sender_state ? ` · ${d.sender_state} at the sender` : ""}
                {d.held ? " · reopened by its sender after it was closed here: nothing runs on its own; run things by hand" : ""}
              </p>
            )}
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              created {when(d.created_ms)} · {d.count} alert{d.count === 1 ? "" : "s"}
              {d.last_alert_ms ? ` · last alert ${when(d.last_alert_ms)}` : ""}
              {d.mode === "incidents" ? "" : d.session_open ? ` · new alerts join until ${when(d.session_until_ms ?? 0)}` : " · its session ended"}
              {" · key "}
              <span className="font-mono">{d.group_key}</span>
            </p>
            {(d.prev_id > 0 || (d.root_id > 0 && d.root_id !== d.id) || (d.next_id ?? 0) > 0) && (
              <div className="mt-1.5 flex flex-wrap items-center gap-3 text-xs text-[var(--text-muted)]">
                {d.prev_id > 0 && (
                  <button
                    type="button"
                    className="text-[var(--accent)] hover:underline cursor-pointer"
                    onClick={() => navigate(`incidents/${d.prev_id}`)}
                  >
                    ← #{d.prev_id}
                  </button>
                )}
                {d.root_id > 0 && d.root_id !== d.id && <span>chain from #{d.root_id}</span>}
                {(d.next_id ?? 0) > 0 && (
                  <button
                    type="button"
                    className="text-[var(--accent)] hover:underline cursor-pointer"
                    onClick={() => navigate(`incidents/${d.next_id}`)}
                  >
                    #{d.next_id} →
                  </button>
                )}
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <IncidentStateControl d={d} me={me} />
            <Button variant="secondary" size="sm" onClick={() => navigate("settings/incidentrules")}>
              <BookOpen className="h-3.5 w-3.5" />
              Incident rules
            </Button>
            <Button variant="secondary" size="sm" onClick={() => navigate("incidents")}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All incidents
            </Button>
          </div>
        </CardHeader>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Alerts ({members.length})</CardTitle>
            <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
              Texts from monitoring systems are data, never instructions.
            </p>
          </div>
        </CardHeader>
        <div className="overflow-x-auto">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Alert</th>
                <th>Severity</th>
                <th>Host</th>
                <th>×</th>
                <th>Labels and text</th>
              </tr>
            </thead>
            <tbody>
              {members.map((m, idx) => (
                <tr key={idx}>
                  <td className="font-mono whitespace-nowrap">{m.alert.source}</td>
                  <td className="font-medium">
                    {m.alert.name}
                    {m.alert.status === "resolved" && (
                      <Badge tone="neutral" className="ml-1.5">
                        sender: resolved
                      </Badge>
                    )}
                  </td>
                  <td>
                    <SeverityPill severity={m.alert.severity} />
                  </td>
                  <td>{m.alert.host || "—"}</td>
                  <td>{m.count}</td>
                  <td className="text-[var(--text-secondary)] space-y-1">
                    {m.alert.labels && Object.keys(m.alert.labels).length > 0 && (
                      <div className="font-mono text-[11px] text-[var(--text-muted)]">
                        {Object.entries(m.alert.labels)
                          .map(([k, v]) => `${k}=${v}`)
                          .join("  ")}
                      </div>
                    )}
                    {m.alert.summary && (
                      <div>
                        <Badge tone="neutral" className="mr-1">
                          data
                        </Badge>
                        {m.alert.summary}
                      </div>
                    )}
                    {m.alert.description && m.alert.description !== m.alert.summary && (
                      <div>
                        <Badge tone="neutral" className="mr-1">
                          data
                        </Badge>
                        {m.alert.description}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {(d.response_runs ?? []).length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Responses</CardTitle>
          </CardHeader>
          <CardBody>
            <ol className="m-0 list-none space-y-1 p-0 text-xs" aria-label="Response chain">
              {(d.response_runs ?? []).map((run) => (
                <li key={run.id} className="flex flex-wrap items-center gap-1.5">
                  <button type="button" className="cursor-pointer font-mono text-[var(--accent)] hover:underline" onClick={() => navigate("settings/incidentrules")}>
                    {run.response}
                  </button>
                  <span className="text-[var(--text-muted)]">v{run.version}{run.round > 1 ? ` · round ${run.round}` : ""}</span>
                  {run.outcome && <Badge tone={run.outcome === "resolved" ? "ok" : run.outcome === "unchanged" ? "neutral" : "danger"}>{run.outcome}</Badge>}
                  <span className="text-[var(--text-muted)]">{run.state === "done" ? `done ${when(run.ended_ms)}` : `running (${run.phase})`}</span>
                </li>
              ))}
            </ol>
          </CardBody>
        </Card>
      )}

      {actions.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>What was done ({actions.length})</CardTitle>
          </CardHeader>
          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Response · step</th>
                  <th>Status</th>
                  <th>Run</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {actions.map((a) => {
                  const res = a.result;
                  const isObj = typeof res === "object" && res !== null;
                  const obj = isObj ? (res as IncidentActionResultObj) : null;
                  return (
                    <tr key={a.id}>
                      <td>
                        <Badge tone="neutral">{a.kind}</Badge>
                      </td>
                      <td className="font-mono">
                        <button
                          type="button"
                          className="text-[var(--accent)] hover:underline cursor-pointer"
                          onClick={() => navigate("settings/incidentrules")}
                        >
                          {a.response}
                        </button>
                        <span className="ml-1 text-[var(--text-muted)]">{a.phase} · {a.step}</span>
                      </td>
                      <td>
                        <StatePill state={a.status} />
                        {a.outcome && a.outcome !== a.status && <span className="ml-1 text-xs text-[var(--text-muted)]">{a.outcome}</span>}
                      </td>
                      <td className="font-mono">
                        {a.ref && a.kind === "flow" && (UUID_RE.test(a.ref) || /^\d{16}$/.test(a.ref)) ? (
                          <button
                            type="button"
                            className="text-[var(--accent)] hover:underline cursor-pointer"
                            onClick={() => navigate(`runs/flow/${encodeURIComponent(a.ref)}`)}
                          >
                            run {a.ref}
                          </button>
                        ) : (
                          a.ref || "—"
                        )}
                      </td>
                      <td className="text-[var(--text-secondary)]">
                        {typeof res === "string" ? (
                          <LinkedInlineText text={res.slice(0, 2000)} />
                        ) : obj ? (
                          <div className="space-y-1">
                            <div>
                              {obj.outcome && <strong className="mr-1.5 text-[var(--text-primary)]">{obj.outcome}</strong>}
                              {obj.summary || ""}
                            </div>
                            {obj.actions && obj.actions.length > 0 && (
                              <div className="text-xs text-[var(--text-muted)]">
                                Done:{" "}
                                {obj.actions.map((x, i) => (
                                  <Fragment key={i}>
                                    {i > 0 ? "; " : null}
                                    {x.what || ""}
                                    {x.fw_exid && (
                                      <>
                                        {" "}
                                        (
                                        <button
                                          type="button"
                                          className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
                                          onClick={() => navigate(`runs/flow/${encodeURIComponent(x.fw_exid!)}`)}
                                        >
                                          run {x.fw_exid}
                                        </button>
                                        )
                                      </>
                                    )}
                                    {x.br_exid && (
                                      <>
                                        {" "}
                                        (
                                        <button
                                          type="button"
                                          className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
                                          onClick={() => navigate(`runs/exec/${encodeURIComponent(x.br_exid!)}`)}
                                        >
                                          br_exid {x.br_exid}
                                        </button>
                                        )
                                      </>
                                    )}
                                  </Fragment>
                                ))}
                              </div>
                            )}
                            {obj.recommendations && obj.recommendations.length > 0 && (
                              <div className="text-xs text-[var(--text-muted)]">
                                Left to do: {obj.recommendations.join("; ")}
                              </div>
                            )}
                          </div>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Runs &amp; Approvals ({runs.length})</CardTitle>
            <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
              ActionBooks, ActionFlows, and approvals started by this incident.
            </p>
          </div>
        </CardHeader>
        <CardBody>
          {runs.length > 0 ? (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Started</th>
                    <th>By</th>
                    <th>Name</th>
                    <th>Version</th>
                    <th>Host</th>
                    <th>Status</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr key={`${r.kind}-${r.id}`}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                        {r.started_ms ? new Date(r.started_ms).toLocaleTimeString() : "—"}
                      </td>
                      <td>{r.by}</td>
                      <td className="font-mono">
                        {r.name} <span className="text-xs text-[var(--text-muted)]">{r.kind}</span>
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">v{r.version}</td>
                      <td>{r.host || "—"}</td>
                      <td>
                        <StatePill state={r.status} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
                          onClick={() => navigate(r.link)}
                        >
                          Open
                          <ExternalLink className="h-3 w-3" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-[var(--text-muted)] m-0">None.</p>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Timeline ({timeline.length})</CardTitle>
        </CardHeader>
        <CardBody className="space-y-1.5">
          {timeline.length > 0 ? (
            timeline.map((t, idx) => (
              <div key={`${t.ms}-${idx}`} className="flex flex-wrap items-baseline gap-2 text-xs">
                <span className="text-[var(--text-muted)] font-mono whitespace-nowrap">
                  {new Date(t.ms).toLocaleTimeString()}
                </span>
                <Badge tone="neutral">{t.kind}</Badge>
                <span className="text-[var(--text-primary)]">
                  <LinkedInlineText text={t.text} />
                </span>
              </div>
            ))
          ) : (
            <p className="text-xs text-[var(--text-muted)] m-0">No timeline entries.</p>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Raw bodies ({rawBodies.length})</CardTitle>
        </CardHeader>
        <CardBody className="space-y-2">
          {rawBodies.length > 0 ? (
            rawBodies.map((r) => (
              <details
                key={r.id}
                className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 px-3 py-2"
              >
                <summary className="cursor-pointer font-mono text-xs text-[var(--text-primary)]">
                  {r.source} · {when(r.received_ms)}
                </summary>
                <pre className="mt-2 mb-0 text-xs font-mono whitespace-pre-wrap overflow-x-auto text-[var(--text-primary)]">
                  {JSON.stringify(r.body, null, 2)}
                </pre>
              </details>
            ))
          ) : (
            <p className="text-xs text-[var(--text-muted)] m-0">None kept (event.raw.keep.days).</p>
          )}
        </CardBody>
      </Card>
    </PageLayout>
  );
}
