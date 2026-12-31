// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, BookOpen, RefreshCw, ShieldAlert, Workflow } from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { api } from "../../api/client";
import type { IncidentList as IncidentListResponse } from "../../api/types";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, SeverityPill, type BadgeTone } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Input, Select } from "../../components/ui/Input";
import { TabContent, Tabs } from "../../components/ui/Tabs";
import { useToast } from "../../components/ui/Toast";
import { ago, when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { IncidentDetailPage } from "./IncidentDetailPage";

export interface AlertItem {
  id: number;
  received_ms: number;
  source: string;
  name: string;
  status: string;
  severity: string;
  host: string;
  /** The VIRCA host's action group ("" when VIRCA does not know the host). */
  action_group: string;
  fingerprint: string;
  count_in_incident: number;
  incident_id: number;
  incident_name: string;
  opened: boolean;
  outcome: string;
  raw_kept: boolean;
}

export interface AlertsListResponse {
  alerts: AlertItem[];
  next_before: number | null;
}

export interface DeadEvent {
  id: number;
  source: string;
  received_ms: number;
  tries: number;
  error: string;
}

export interface IncidentStatusResponse {
  processor?: { enabled: boolean };
  queued: number;
  waiting_alerts: number;
  dead: DeadEvent[];
  last_tick_ms?: number;
  parsed_total?: number;
  incidents_total?: number;
}

const SEVERITIES = ["normal", "minor", "warning", "major", "critical"] as const;
const RANGE_SPAN_MS: Record<string, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
  all: 0,
};

/** The one browser tab the Incident pipeline page opens in (a second click brings it back). */
export const INCIDENT_PIPELINE_WINDOW = "incident-pipeline";

export function IncidentsPage({ me, route }: RoutePageProps) {
  const canView = me.permissions.includes("incident.view");
  if (!canView) {
    return (
      <PageLayout archetype="fluid">
        <Card>
          <CardBody>
            <EmptyState
              title="Access denied"
              description="You need the incident.view permission to view incidents and alerts."
            />
          </CardBody>
        </Card>
      </PageLayout>
    );
  }

  if (route.segments[0] && /^\d+$/.test(route.segments[0])) {
    return <IncidentDetailPage me={me} incidentId={route.segments[0]} />;
  }

  const initialTab = route.segments[0] === "alerts" ? "alerts" : "incidents";
  return <PageLayout archetype="fluid"><IncidentsListView me={me} tab={initialTab} /></PageLayout>;
}

function IncidentsListView({
  me,
  tab,
}: {
  me: RoutePageProps["me"];
  tab: "incidents" | "alerts";
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const canManageEvents = me.permissions.includes("event.manage");

  // Draft filter form inputs
  const [rangeInput, setRangeInput] = useState("24h");
  const [qInput, setQInput] = useState("");
  const [sourceInput, setSourceInput] = useState("");
  const [sevInput, setSevInput] = useState("");
  const [openedInput, setOpenedInput] = useState(true);
  const [nameInput, setNameInput] = useState("");
  const [attrInput, setAttrInput] = useState("");
  const [stateInput, setStateInput] = useState("");

  // Applied filter values + cursor stack per tab
  const [applied, setApplied] = useState({
    range: "24h",
    q: "",
    source: "",
    severity: "",
    opened: true,
    name: "",
    attr: "",
    state: "",
    appliedAt: Date.now(),
  });
  const [cursors, setCursors] = useState<{ incidents: number[]; alerts: number[] }>({
    incidents: [0],
    alerts: [0],
  });
  const [reprocessBusy, setReprocessBusy] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const pageStack = cursors[tab];
  const before = pageStack[pageStack.length - 1] || 0;

  const queryString = useMemo(() => {
    const qs = new URLSearchParams({ limit: "50" });
    if (before > 0) qs.set("before", String(before));
    const span = RANGE_SPAN_MS[applied.range] ?? 0;
    if (span > 0) qs.set("from_ms", String(applied.appliedAt - span));
    if (applied.q) qs.set("q", applied.q);
    if (applied.source) qs.set("source", applied.source);
    if (applied.severity) qs.set("severity", applied.severity);
    if (tab === "incidents" && applied.opened) qs.set("opened", "true");
    if (tab === "incidents" && applied.name) qs.set("name", applied.name);
    if (tab === "incidents" && applied.attr) qs.set("attr", applied.attr);
    if (tab === "incidents" && applied.state) qs.set("state", applied.state);
    return qs.toString();
  }, [applied, before, tab]);

  const incidentsQ = useQuery({
    queryKey: ["incidents", "list", queryString],
    queryFn: () => api.get<IncidentListResponse>(`/api/incidents?${queryString}`),
    enabled: tab === "incidents",
  });

  const alertsQ = useQuery({
    queryKey: ["incidents", "alerts", queryString],
    queryFn: () => api.get<AlertsListResponse>(`/api/alerts?${queryString}`),
    enabled: tab === "alerts",
  });

  const statusQ = useQuery({
    queryKey: ["incidents", "status"],
    queryFn: () => api.get<IncidentStatusResponse>("/api/incident-status"),
  });

  const incidents = incidentsQ.data?.incidents ?? [];
  const alerts = alertsQ.data?.alerts ?? [];
  const nextBefore = tab === "incidents" ? incidentsQ.data?.next_before ?? null : alertsQ.data?.next_before ?? null;
  const deadEvents = statusQ.data?.dead ?? [];
  const proc = statusQ.data?.processor;

  function handleApply(ev: FormEvent) {
    ev.preventDefault();
    setApplied({
      range: rangeInput,
      q: qInput.trim(),
      source: sourceInput.trim(),
      severity: sevInput,
      opened: openedInput,
      name: nameInput.trim(),
      attr: attrInput.trim(),
      state: stateInput,
      appliedAt: Date.now(),
    });
    setCursors({ incidents: [0], alerts: [0] });
  }

  function handleNextPage() {
    if (!nextBefore) return;
    setCursors((prev) => ({
      ...prev,
      [tab]: [...prev[tab], nextBefore],
    }));
  }

  function handlePrevPage() {
    setCursors((prev) => ({
      ...prev,
      [tab]: prev[tab].length > 1 ? prev[tab].slice(0, -1) : [0],
    }));
  }

  async function handleReprocessOne(id: number) {
    setReprocessBusy(String(id));
    setActionErr(null);
    try {
      await api.post(`/api/event-dead/${encodeURIComponent(String(id))}/reprocess`);
      toast.push(`Requeued dead event #${id}`, "ok");
      await qc.invalidateQueries({ queryKey: ["incidents", "status"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to reprocess dead event");
    } finally {
      setReprocessBusy(null);
    }
  }

  async function handleReprocessAll() {
    setReprocessBusy("all");
    setActionErr(null);
    try {
      const res = await api.post<{ requeued?: number }>("/api/event-dead/reprocess");
      toast.push(`Requeued ${res?.requeued ?? deadEvents.length} dead event(s)`, "ok");
      await qc.invalidateQueries({ queryKey: ["incidents", "status"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to reprocess dead events");
    } finally {
      setReprocessBusy(null);
    }
  }

  const activeLoading = tab === "incidents" ? incidentsQ.isLoading : alertsQ.isLoading;
  const activeError =
    tab === "incidents"
      ? incidentsQ.error instanceof Error
        ? incidentsQ.error.message
        : null
      : alertsQ.error instanceof Error
        ? alertsQ.error.message
        : null;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-wrap">
          <div>
            <CardTitle className="text-base">Incidents</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Read only. Events from monitoring systems become alerts and are bundled per window into incidents;{" "}
              <button
                type="button"
                className="text-[var(--accent)] hover:underline cursor-pointer"
                onClick={() => navigate("settings/incidentrules")}
              >
                Incident rules
              </button>{" "}
              decide what happens.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => window.open("#incident-pipeline", INCIDENT_PIPELINE_WINDOW)}>
              <Workflow className="h-3.5 w-3.5" />
              Incident pipeline
            </Button>
            <Button variant="secondary" size="sm" onClick={() => navigate("settings/incidentrules")}>
              <BookOpen className="h-3.5 w-3.5" />
              Incident rules
            </Button>
          </div>
        </CardHeader>

        <CardBody className="space-y-4">
          {statusQ.data && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 px-3 py-2 text-xs">
              <Badge tone={proc?.enabled ? "ok" : "warn"}>
                {proc?.enabled ? "processor on" : "processor off"}
              </Badge>
              <span className="text-[var(--text-muted)]">
                · {statusQ.data.queued} queued · {statusQ.data.waiting_alerts} alerts waiting
              </span>
              {deadEvents.length > 0 && (
                <Badge tone="danger" className="gap-1">
                  <AlertTriangle className="h-3 w-3" />
                  {deadEvents.length} dead
                </Badge>
              )}
            </div>
          )}

          <Tabs
            value={tab}
            onValueChange={(v) => navigate(v === "alerts" ? "incidents/alerts" : "incidents")}
            items={[
              { value: "incidents", label: "Incidents" },
              { value: "alerts", label: "Alerts", badge: deadEvents.length || undefined },
            ]}
          >
            <TabContent value={tab} className="mt-3 space-y-3">
              <form onSubmit={handleApply} className="flex flex-wrap items-center gap-2">
                <Select
                  aria-label="Time range"
                  value={rangeInput}
                  onChange={(e) => setRangeInput(e.target.value)}
                  className="w-24"
                >
                  <option value="1h">1h</option>
                  <option value="24h">24h</option>
                  <option value="7d">7d</option>
                  <option value="30d">30d</option>
                  <option value="all">all</option>
                </Select>
                <Input
                  aria-label="Search incidents"
                  placeholder="host, title or key"
                  value={qInput}
                  onChange={(e) => setQInput(e.target.value)}
                  className="w-56"
                />
                <Input
                  aria-label="Filter by source"
                  placeholder="source"
                  value={sourceInput}
                  onChange={(e) => setSourceInput(e.target.value)}
                  className="w-32"
                />
                <Select
                  aria-label="Minimum severity"
                  value={sevInput}
                  onChange={(e) => setSevInput(e.target.value)}
                  className="w-40"
                >
                  <option value="">any severity</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {s} or higher
                    </option>
                  ))}
                </Select>
                {tab === "incidents" && (
                  <>
                    <Input
                      aria-label="Filter by name"
                      placeholder="name (grouping rule, glob)"
                      value={nameInput}
                      onChange={(e) => setNameInput(e.target.value)}
                      className="w-48"
                    />
                    <Input
                      aria-label="Filter by attribute"
                      placeholder="attr key=value"
                      value={attrInput}
                      onChange={(e) => setAttrInput(e.target.value)}
                      className="w-36"
                    />
                    <Select aria-label="State" value={stateInput} onChange={(e) => setStateInput(e.target.value)} className="w-28">
                      <option value="">any state</option>
                      <option value="open">open</option>
                      <option value="resolved">resolved</option>
                    </Select>
                  </>
                )}
                {tab === "incidents" && (
                  <label className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)] cursor-pointer select-none px-1">
                    <input
                      type="checkbox"
                      checked={openedInput}
                      onChange={(e) => setOpenedInput(e.target.checked)}
                      className="accent-[var(--accent)]"
                    />
                    only opened
                  </label>
                )}
                <Button type="submit" size="sm" variant="primary">
                  Apply
                </Button>
              </form>

              <FieldError message={actionErr || activeError} />

              {activeLoading ? (
                <div className="space-y-2">
                  <Skeleton className="h-9 w-full" />
                  <Skeleton className="h-9 w-full" />
                </div>
              ) : tab === "incidents" ? (
                incidents.length === 0 ? (
                  <EmptyState title="No incidents in this range" description="Try widening the time range or clearing filters." />
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                    <table className="virca-table">
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Created</th>
                          <th>Incident</th>
                          <th>Severity</th>
                          <th>Alerts</th>
                          <th>Sources</th>
                          <th>Responses</th>
                          <th>Done</th>
                          <th>Chain</th>
                        </tr>
                      </thead>
                      <tbody>
                        {incidents.map((inc) => (
                          <tr key={inc.id}>
                            <td className="whitespace-nowrap">
                              <button
                                type="button"
                                className="font-semibold text-[var(--accent)] hover:underline cursor-pointer"
                                onClick={() => navigate(`incidents/${inc.id}`)}
                              >
                                #{inc.id}
                              </button>
                            </td>
                            <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                              {when(inc.created_ms)}
                            </td>
                            <td>
                              <button
                                type="button"
                                className="text-left text-sm font-medium text-[var(--text-primary)] hover:text-[var(--accent)] cursor-pointer"
                                onClick={() => navigate(`incidents/${inc.id}`)}
                              >
                                {inc.title}
                              </button>
                              <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-[var(--text-muted)]">
                                <Badge tone="neutral">{inc.name}</Badge>
                                {Object.entries(inc.by ?? {}).map(([k, v]) => <span key={k} className="font-mono">{k}={v}</span>)}
                                {Object.entries(inc.attrs ?? {}).map(([k, v]) => <Badge key={k} tone="info">{k}: {v}</Badge>)}
                                {inc.recurred > 0 && <Badge tone="warn">recurred ×{inc.recurred}</Badge>}
                                {inc.mode === "incidents" && <Badge tone="neutral">{inc.sender_key || "sender incident"}</Badge>}
                                {inc.ack_ms > 0 && <Badge tone="info">acknowledged at sender</Badge>}
                                {inc.held && <Badge tone="warn">automatic response held</Badge>}
                              </div>
                            </td>
                            <td className="space-x-1">
                              <SeverityPill severity={inc.max_severity} />
                              {inc.opened && inc.state === "resolved" && <Badge tone="ok">resolved</Badge>}
                            </td>
                            <td>{inc.count}</td>
                            <td className="font-mono">{(inc.sources ?? []).join(", ") || "—"}</td>
                            <td className="font-mono">
                              {(inc.responses ?? []).length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {inc.responses.map((r) => (
                                    <button
                                      key={r}
                                      type="button"
                                      className="text-[var(--accent)] hover:underline cursor-pointer"
                                      onClick={() => navigate("settings/incidentrules")}
                                    >
                                      {r}
                                    </button>
                                  ))}
                                </div>
                              ) : (
                                <span className="text-xs text-[var(--text-muted)]">{inc.opened ? "none" : "—"}</span>
                              )}
                            </td>
                            <td className="space-y-1">
                              <div className="flex flex-wrap gap-1">
                                {inc.notified && <Badge tone="neutral">notify</Badge>}
                                {(inc.actions ?? []).map((a, idx) => {
                                  const tone: BadgeTone =
                                    a.status === "done" ? "ok" : a.status === "failed" ? "danger" : "neutral";
                                  return (
                                    <Badge key={idx} tone={tone}>
                                      {a.kind} {a.status}
                                      {a.outcome ? `: ${a.outcome}` : ""}
                                    </Badge>
                                  );
                                })}
                                {!inc.notified && (inc.actions ?? []).length === 0 && (inc.runs ?? []).length === 0 && (
                                  <span className="text-xs text-[var(--text-muted)]">
                                    {inc.opened ? "—" : "recorded"}
                                  </span>
                                )}
                              </div>
                              {(inc.runs ?? []).length > 0 && (
                                <div className="space-y-0.5">
                                  {inc.runs.map((r, idx) => (
                                    <div key={idx} className="text-xs">
                                      <button
                                        type="button"
                                        className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
                                        onClick={() => navigate(r.link)}
                                      >
                                        ▶ {r.name}
                                      </button>{" "}
                                      <span className="text-[var(--text-muted)]">{r.status}</span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </td>
                            <td className="whitespace-nowrap">
                              {inc.prev_id > 0 ? (
                                <button
                                  type="button"
                                  className="text-[var(--accent)] hover:underline cursor-pointer"
                                  onClick={() => navigate(`incidents/${inc.prev_id}`)}
                                >
                                  continues #{inc.prev_id}
                                </button>
                              ) : (
                                "—"
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : alerts.length === 0 ? (
                <EmptyState title="No alerts in this range" description="Try widening the time range or clearing filters." />
              ) : (
                <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>Received</th>
                        <th>Source</th>
                        <th>Alert</th>
                        <th>Severity</th>
                        <th>Host</th>
                        <th>Action group</th>
                        <th>×</th>
                        <th>Incident</th>
                        <th>Became</th>
                      </tr>
                    </thead>
                    <tbody>
                      {alerts.map((a) => (
                        <tr key={a.id}>
                          <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                            {new Date(a.received_ms).toLocaleTimeString()}
                          </td>
                          <td className="font-mono">{a.source}</td>
                          <td className="font-medium">
                            {a.name}
                            {a.status === "resolved" && (
                              <Badge tone="neutral" className="ml-1.5">
                                sender: resolved
                              </Badge>
                            )}
                          </td>
                          <td>
                            <SeverityPill severity={a.severity} />
                          </td>
                          <td>{a.host || "—"}</td>
                          <td className="text-xs font-mono text-[var(--text-muted)]" title={a.fingerprint}>
                            {a.action_group || "—"}
                          </td>
                          <td>{a.count_in_incident}</td>
                          <td className="text-xs font-mono text-[var(--text-muted)]">{a.incident_name || "—"}</td>
                          <td>
                            {a.incident_id > 0 ? (
                              <button
                                type="button"
                                className="text-[var(--accent)] hover:underline cursor-pointer"
                                onClick={() => navigate(`incidents/${a.incident_id}`)}
                              >
                                {a.outcome}
                              </button>
                            ) : (
                              a.outcome
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {(pageStack.length > 1 || nextBefore !== null) && (
                <div className="flex items-center gap-2">
                  {pageStack.length > 1 && (
                    <Button size="sm" variant="secondary" onClick={handlePrevPage}>
                      Newer
                    </Button>
                  )}
                  {nextBefore !== null && (
                    <Button size="sm" variant="secondary" onClick={handleNextPage}>
                      Older
                    </Button>
                  )}
                </div>
              )}
            </TabContent>
          </Tabs>
        </CardBody>
      </Card>

      {deadEvents.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[var(--danger)]" />
              <div>
                <CardTitle>Dead events ({deadEvents.length})</CardTitle>
                <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                  Bodies the adapter could not read after the allowed tries. Fix the adapter or source, then reprocess.
                </p>
              </div>
            </div>
            {canManageEvents && (
              <Button
                size="sm"
                variant="secondary"
                disabled={reprocessBusy !== null}
                onClick={() => void handleReprocessAll()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {reprocessBusy === "all" ? "Reprocessing..." : "Reprocess all"}
              </Button>
            )}
          </CardHeader>
          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Source</th>
                  <th>When</th>
                  <th>Tries</th>
                  <th>Error</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {deadEvents.map((d) => (
                  <tr key={d.id}>
                    <td className="font-mono">{d.id}</td>
                    <td className="font-mono">{d.source}</td>
                    <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{ago(d.received_ms)}</td>
                    <td>{d.tries}</td>
                    <td className="text-[var(--danger)]">{d.error}</td>
                    <td className="text-right">
                      {canManageEvents && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={reprocessBusy !== null}
                          onClick={() => void handleReprocessOne(d.id)}
                        >
                          {reprocessBusy === String(d.id) ? "Reprocessing..." : "Reprocess"}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
