// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, Copy, FileCode, Play, Plus, RefreshCw, Webhook } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, appOriginPath } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge, SeverityPill } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";

interface EventSource {
  name: string;
  channel: string;
  adapter: string;
  overrides: {
    group_by?: string[];
    fingerprint_by?: string[];
    open_level?: string;
    min_count?: number;
  };
  config: {
    signed?: boolean;
    url?: string;
  };
  created_by: string;
  created_ms: number;
  last_ms: number;
}

interface EventAdapterSummary {
  name: string;
  version: number;
  description: string;
  builtin: boolean;
  by: string;
  ms: number;
}

interface EventAdapterDetail {
  name: string;
  current: {
    version: number;
    yaml: string;
    builtin: boolean;
    by: string;
    ms: number;
  };
  versions: Array<{
    version: number;
    yaml: string;
    builtin: boolean;
    by: string;
    ms: number;
  }>;
}

interface DeadEvent {
  id: number;
  source: string;
  received_ms: number;
  tries: number;
  error: string;
}

interface IncidentStatusResponse {
  processor: {
    enabled: boolean;
    principal: string;
  };
  queued: number;
  in_open_windows: number;
  dead: DeadEvent[];
  last_tick_ms: number;
  last_tick_took_ms: number;
  parsed_total: number;
  incidents_total: number;
  rejected_rate_total: number;
  rejected_full_total: number;
  settings: {
    tick_sec: number;
    window_ms: number;
    group_by: string[];
    fingerprint_by: string[];
    open_level: string;
    min_count: number;
    rerun_min: number;
    rate_per_sec: number;
    rate_burst: number;
    queue_max: number;
    body_max_kb: number;
  };
}

interface AdapterTestAlert {
  alert: {
    name: string;
    severity: string;
    host: string;
    status: string;
    labels: Record<string, string>;
    summary?: string;
  };
  fingerprint: string;
  group_key: string;
  matched_host: { vid: string; hostname: string; group: string } | null;
}

interface CreatedEventSource {
  name: string;
  token: string;
  url: string;
  adapter: string;
  secret: string;
}

interface UserSummary {
  username: string;
  disabled?: boolean;
}

const ALERT_SAMPLES: Record<string, string> = {
  whatap:
    '{"pcode": "1234", "projectName": "shop", "oid": "-55", "oname": "web1", "title": "CPU high", "message": "cpu 95%", "level": "Critical", "status": "on", "metricName": "cpu", "metricValue": "95", "metricThreshold": "90"}',
  alertmanager:
    '{"status": "firing", "groupKey": "{}:{alertname=\\"HostDiskFull\\"}", "commonLabels": {}, "alerts": [{"status": "firing", "labels": {"alertname": "HostDiskFull", "instance": "web1:9100", "severity": "warning"}, "annotations": {"summary": "disk 92%"}, "startsAt": "2026-12-09T08:00:00Z", "fingerprint": "abc"}]}',
  grafana:
    '{"groupKey": "g", "commonLabels": {}, "alerts": [{"status": "firing", "labels": {"alertname": "HighLatency", "instance": "web1:3000"}, "annotations": {"summary": "p99 2s"}, "startsAt": "2026-12-09T08:00:00Z", "fingerprint": "g1"}]}',
  generic:
    '{"name": "Backup failed", "host": "web1", "severity": "major", "summary": "nightly backup failed"}',
  native:
    '{"name": "CPU high", "host": "web1", "severity": "critical", "summary": "cpu 95%"}',
};

function shellQuote(val: string): string {
  return `'${String(val).replace(/'/g, `'\\''`)}'`;
}

export function buildEventCurlExample(
  source: string,
  token: string,
  secret: string,
  adapterName: string,
): string {
  const origin = appOriginPath();
  const sample = ALERT_SAMPLES[adapterName] || ALERT_SAMPLES.generic;
  const lines = [
    `URL=${shellQuote(`${origin}/api/hook/event/${source}`)}`,
    `TOKEN=${shellQuote(token)}`,
    `BODY=${shellQuote(sample)}`,
  ];
  const headers = [`-H "Authorization: Bearer $TOKEN"`, `-H "Content-Type: application/json"`];
  if (secret) {
    lines.push(
      `SECRET=${shellQuote(secret)}`,
      `SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $NF}')"`,
    );
    headers.push(`-H "X-Virca-Signature: $SIG"`);
  }
  lines.push(`curl -s -X POST "$URL" ${headers.join(" ")} -d "$BODY"; echo   # 202 {"queued":true}`);
  return lines.join("\n");
}

export function EventSourcesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const canManage = me.permissions.includes("event.manage");
  const canRules = me.permissions.includes("incident.rules");

  // Processor controls
  const [procEnabled, setProcEnabled] = useState(false);
  const [procPrincipal, setProcPrincipal] = useState("");
  const [procBusy, setProcBusy] = useState(false);
  const [procErr, setProcErr] = useState<string | null>(null);

  // Source creation & revocation
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newAdapter, setNewAdapter] = useState("whatap");
  const [newGroupBy, setNewGroupBy] = useState("");
  const [newSecret, setNewSecret] = useState("");
  const [createBusy, setCreateBusy] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedEventSource | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  // Curl example
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedExample, setCopiedExample] = useState(false);
  const [exampleCfg, setExampleCfg] = useState({
    source: "<source>",
    token: "<token>",
    secret: "",
    adapter: "whatap",
  });

  // Dead event reprocess
  const [reprocessBusy, setReprocessBusy] = useState<string | null>(null);

  // Adapter YAML viewer/editor dialog
  const [editAdapterName, setEditAdapterName] = useState<string | null>(null);
  const [adapterYaml, setAdapterYaml] = useState("");
  const [adapterLoading, setAdapterLoading] = useState(false);
  const [adapterVersion, setAdapterVersion] = useState<number>(0);
  const [adapterSaveBusy, setAdapterSaveBusy] = useState(false);
  const [adapterErr, setAdapterErr] = useState<string | null>(null);

  // Adapter tester
  const [testAdapterName, setTestAdapterName] = useState("whatap");
  const [testSourceName, setTestSourceName] = useState("");
  const [testBodyText, setTestBodyText] = useState(ALERT_SAMPLES.whatap);
  const [testBusy, setTestBusy] = useState(false);
  const [testErr, setTestErr] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<AdapterTestAlert[] | null>(null);

  const sourcesQ = useQuery({
    queryKey: ["settings", "event-sources"],
    queryFn: () => api.get<{ sources: EventSource[] }>("/api/event-sources"),
  });

  const adaptersQ = useQuery({
    queryKey: ["settings", "event-adapters"],
    queryFn: () =>
      api.get<{ adapters: EventAdapterSummary[]; native?: string }>("/api/event-adapters"),
  });

  const statusQ = useQuery({
    queryKey: ["settings", "incident-status"],
    queryFn: () => api.get<IncidentStatusResponse>("/api/incident-status"),
  });

  const usersQ = useQuery({
    queryKey: ["settings", "event-sources", "users"],
    enabled: canRules,
    queryFn: () =>
      api
        .get<UserSummary[] | { users: UserSummary[] }>("/api/users")
        .catch(() => [] as UserSummary[]),
  });

  useEffect(() => {
    const pr = statusQ.data?.processor;
    if (pr) {
      setProcEnabled(Boolean(pr.enabled));
      setProcPrincipal(pr.principal || "");
    }
  }, [statusQ.data?.processor]);

  const activeUsers = useMemo(() => {
    const raw = usersQ.data;
    const list = Array.isArray(raw) ? raw : (raw?.users ?? []);
    return list.filter((u) => !u.disabled).map((u) => u.username);
  }, [usersQ.data]);

  const adapterNames = useMemo(() => {
    const list = (adaptersQ.data?.adapters ?? []).map((a) => a.name);
    if (!list.includes("native")) list.push("native");
    return list;
  }, [adaptersQ.data]);

  const curlExample = useMemo(
    () =>
      buildEventCurlExample(
        exampleCfg.source,
        exampleCfg.token,
        exampleCfg.secret,
        exampleCfg.adapter,
      ),
    [exampleCfg],
  );

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    void qc.invalidateQueries({ queryKey: ["settings", "event-adapters"] });
    void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
  }

  async function saveProcessor() {
    setProcBusy(true);
    setProcErr(null);
    try {
      await api.put("/api/incident-processor", {
        enabled: procEnabled,
        principal: procPrincipal.trim(),
      });
      toast.push("Incident processor updated.", "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
    } catch (e) {
      setProcErr(e instanceof Error ? e.message : "Failed to update incident processor");
    } finally {
      setProcBusy(false);
    }
  }

  async function handleCreateSource() {
    setCreateBusy(true);
    setCreateErr(null);
    try {
      const groupBy = newGroupBy
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const r = await api.post<{ name: string; token: string; url: string; adapter: string }>(
        "/api/event-sources",
        {
          name: newName.trim(),
          adapter: newAdapter,
          channel: "webhook",
          config: { secret: newSecret.trim() },
          overrides: groupBy.length > 0 ? { group_by: groupBy } : {},
        },
      );
      setCreated({
        name: r.name,
        token: r.token,
        url: r.url,
        adapter: r.adapter || newAdapter,
        secret: newSecret.trim(),
      });
      setCreateOpen(false);
      toast.push(`Created event source ${r.name}.`, "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    } catch (e) {
      setCreateErr(e instanceof Error ? e.message : "Failed to create event source");
    } finally {
      setCreateBusy(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    try {
      await api.post(`/api/event-sources/${encodeURIComponent(revokeTarget)}/revoke`);
      toast.push(`Revoked event source ${revokeTarget}.`, "ok");
      setRevokeTarget(null);
      void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revoke event source", "error");
    } finally {
      setRevokeBusy(false);
    }
  }

  async function reprocessDead(id?: number) {
    const key = id === undefined ? "all" : String(id);
    setReprocessBusy(key);
    try {
      const path = id === undefined ? "/api/event-dead/reprocess" : `/api/event-dead/${id}/reprocess`;
      const res = await api.post<{ requeued: number }>(path);
      toast.push(`Requeued ${res.requeued} dead event(s).`, "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to reprocess dead event", "error");
    } finally {
      setReprocessBusy(null);
    }
  }

  async function openAdapterEditor(adapterName: string) {
    setEditAdapterName(adapterName);
    setAdapterLoading(true);
    setAdapterErr(null);
    setAdapterYaml("");
    try {
      const detail = await api.get<EventAdapterDetail>(
        `/api/event-adapters/${encodeURIComponent(adapterName)}`,
      );
      setAdapterYaml(detail.current?.yaml ?? "");
      setAdapterVersion(detail.current?.version ?? 0);
    } catch (e) {
      setAdapterErr(e instanceof Error ? e.message : "Failed to load adapter YAML");
    } finally {
      setAdapterLoading(false);
    }
  }

  async function saveAdapterYaml() {
    if (!editAdapterName) return;
    setAdapterSaveBusy(true);
    setAdapterErr(null);
    try {
      const res = await api.put<{ name: string; version: number }>(
        `/api/event-adapters/${encodeURIComponent(editAdapterName)}`,
        { yaml: adapterYaml },
      );
      toast.push(`Saved adapter ${res.name} v${res.version}.`, "ok");
      setEditAdapterName(null);
      void qc.invalidateQueries({ queryKey: ["settings", "event-adapters"] });
    } catch (e) {
      setAdapterErr(e instanceof Error ? e.message : "Failed to save adapter");
    } finally {
      setAdapterSaveBusy(false);
    }
  }

  async function runAdapterTest() {
    setTestErr(null);
    setTestResults(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(testBodyText);
    } catch (e) {
      setTestErr(`Body is not valid JSON: ${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    setTestBusy(true);
    try {
      const r = await api.post<{ alerts: AdapterTestAlert[] }>("/api/event-adapters/test", {
        source: testSourceName,
        adapter: testAdapterName,
        body: parsed,
      });
      setTestResults(r.alerts ?? []);
    } catch (e) {
      setTestErr(e instanceof Error ? e.message : "Adapter test failed");
    } finally {
      setTestBusy(false);
    }
  }

  function copyText(text: string, which: "token" | "example") {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    if (which === "token") {
      setCopiedToken(true);
      window.setTimeout(() => setCopiedToken(false), 1500);
    } else {
      setCopiedExample(true);
      window.setTimeout(() => setCopiedExample(false), 1500);
    }
  }

  if (sourcesQ.isLoading || adaptersQ.isLoading || statusQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-36 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (sourcesQ.isError || adaptersQ.isError || statusQ.isError) {
    const err = sourcesQ.error || adaptersQ.error || statusQ.error;
    return (
      <Card>
        <CardBody>
          <FieldError
            message={err instanceof Error ? err.message : "Failed to load event source settings."}
          />
        </CardBody>
      </Card>
    );
  }

  const sources = sourcesQ.data?.sources ?? [];
  const adapters = adaptersQ.data?.adapters ?? [];
  const status = statusQ.data!;
  const stSettings = status.settings;
  const deadEvents = status.dead ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-start gap-2.5">
            <Webhook className="mt-0.5 h-4 w-4 text-[var(--accent)] shrink-0" />
            <div>
              <CardTitle>Webhook - Event</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                Monitoring systems post events to{" "}
                <code className="font-mono">{appOriginPath()}/api/hook/event/&lt;source&gt;</code>.
                Adapters normalize each event into alerts bundled every{" "}
                {Math.round((stSettings?.window_ms || 60_000) / 1000)}s by{" "}
                <code className="font-mono">{(stSettings?.group_by || []).join(", ") || "default"}</code>.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => navigate("incidents")}
              className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
            >
              Incidents
            </button>
            <span className="text-[var(--text-muted)]">·</span>
            <button
              type="button"
              onClick={() => navigate("settings/incidentrules")}
              className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
            >
              Incident rules
            </button>
          </div>
        </CardHeader>

        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {status.processor.enabled ? (
              <Badge tone="ok">Processor on</Badge>
            ) : (
              <Badge tone="warn">Processor off</Badge>
            )}
            <span className="text-[var(--text-secondary)]">
              Queued: <strong>{status.queued}</strong> · Open windows:{" "}
              <strong>{status.in_open_windows}</strong> · Last tick:{" "}
              <strong>
                {status.last_tick_ms
                  ? `${ago(status.last_tick_ms)} (${status.last_tick_took_ms} ms)`
                  : "never"}
              </strong>{" "}
              · Refused: {status.rejected_rate_total} rate, {status.rejected_full_total} queue full
            </span>
          </div>

          <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3 space-y-2">
            <div className="virca-field-row">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-primary)] pb-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  aria-label="Incident processor enabled"
                  disabled={!canRules}
                  checked={procEnabled}
                  onChange={(e) => setProcEnabled(e.target.checked)}
                />
                Processor enabled
              </label>
              <div className="w-72">
                <Label htmlFor="event-proc-principal">Acts as principal</Label>
                <Input
                  id="event-proc-principal"
                  list="event-proc-users"
                  disabled={!canRules}
                  value={procPrincipal}
                  onChange={(e) => setProcPrincipal(e.target.value)}
                  placeholder="user or mcp:token"
                />
                <datalist id="event-proc-users">
                  {activeUsers.map((u) => (
                    <option key={u} value={u} />
                  ))}
                </datalist>
              </div>
              {canRules && (
                <Button variant="primary" disabled={procBusy} onClick={() => void saveProcessor()}>
                  {procBusy ? "Saving..." : "Save processor"}
                </Button>
              )}
              <Button variant="ghost" onClick={refreshAll} className="ml-auto">
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </Button>
            </div>
            <FieldError message={procErr} />
          </div>
        </CardBody>
      </Card>

      {deadEvents.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-[var(--danger)]" />
              <CardTitle>Dead events ({deadEvents.length})</CardTitle>
            </div>
            {canManage && (
              <Button
                size="sm"
                variant="secondary"
                disabled={reprocessBusy !== null}
                onClick={() => void reprocessDead()}
              >
                {reprocessBusy === "all" ? "Reprocessing..." : "Reprocess all"}
              </Button>
            )}
          </CardHeader>
          <CardBody className="p-0">
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Source</th>
                    <th>Received</th>
                    <th>Error</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {deadEvents.map((d) => (
                    <tr key={d.id}>
                      <td className="font-mono">{d.id}</td>
                      <td className="font-mono">{d.source}</td>
                      <td className="text-xs text-[var(--text-muted)]" title={when(d.received_ms)}>
                        {ago(d.received_ms)}
                      </td>
                      <td className="text-[var(--danger)]">{d.error}</td>
                      <td className="text-right">
                        {canManage && (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={reprocessBusy !== null}
                            onClick={() => void reprocessDead(d.id)}
                          >
                            {reprocessBusy === String(d.id) ? "Retrying..." : "Retry"}
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardBody>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Event sources</CardTitle>
          {canManage && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setNewName("");
                setNewAdapter(adapterNames[0] || "whatap");
                setNewGroupBy("");
                setNewSecret("");
                setCreateErr(null);
                setCreateOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              New source
            </Button>
          )}
        </CardHeader>
        <CardBody className="space-y-4">
          {created && (
            <div
              data-testid="event-created-token-banner"
              className="rounded-lg border border-[var(--accent)] bg-[var(--accent-soft)]/30 p-3.5 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  Token for <code className="font-mono">{created.name}</code> (shown only once)
                </div>
                <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
                  Dismiss
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <pre className="m-0 flex-1 rounded-md border border-[var(--border-default)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-xs break-all">
                  {created.token}
                </pre>
                <Button size="sm" variant="secondary" onClick={() => copyText(created.token, "token")}>
                  {copiedToken ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedToken ? "Copied" : "Copy"}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    setExampleCfg({
                      source: created.name,
                      token: created.token,
                      secret: created.secret,
                      adapter: created.adapter,
                    });
                    toast.push("Filled webhook curl example below.", "ok");
                  }}
                >
                  Fill in example
                </Button>
              </div>
              <div className="text-xs text-[var(--text-secondary)]">
                URL:{" "}
                <code className="font-mono">
                  {appOriginPath()}
                  {created.url}
                </code>
              </div>
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Channel</th>
                  <th>Adapter</th>
                  <th>Signature</th>
                  <th>Last event</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {sources.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-xs text-[var(--text-muted)]">
                      No sources yet.
                    </td>
                  </tr>
                ) : (
                  sources.map((src) => (
                    <tr key={src.name}>
                      <td className="font-mono font-semibold">{src.name}</td>
                      <td className="font-mono">{src.channel}</td>
                      <td className="font-mono">{src.adapter}</td>
                      <td>
                        {src.config?.signed ? (
                          <Badge tone="ok">HMAC</Badge>
                        ) : (
                          <Badge>token only</Badge>
                        )}
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">
                        {src.last_ms ? ago(src.last_ms) : "never"}
                      </td>
                      <td className="text-right">
                        {canManage && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setRevokeTarget(src.name)}
                          >
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="border-t border-[var(--border-default)] pt-3 virca-stack virca-form virca-prose">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[var(--text-primary)]">
                Sending an event
              </span>
              <Button size="sm" variant="secondary" onClick={() => copyText(curlExample, "example")}>
                {copiedExample ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedExample ? "Copied" : "Copy"}
              </Button>
            </div>
            <pre
              data-testid="event-curl-example"
              className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre-wrap break-all"
            >
              {curlExample}
            </pre>
            <p className="m-0 text-xs text-[var(--text-muted)]">
              WhaTap: create without a secret and add{" "}
              <code className="font-mono">Authorization: Bearer vevt_…</code> as a user header.
              Responses: <strong>202</strong> queued, 401 token/signature, 413 too large, 429 rate
              limited, 503 queue full.
            </p>
          </div>
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Adapters</CardTitle>
            <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
              YAML mappings turning monitoring webhooks into normalized alerts. Custom edits are
              preserved across library updates.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-4">
          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Adapter</th>
                  <th>Version</th>
                  <th>Description</th>
                  <th className="text-right">YAML</th>
                </tr>
              </thead>
              <tbody>
                {adapters.map((a) => (
                  <tr key={a.name}>
                    <td className="font-mono font-semibold">{a.name}</td>
                    <td>
                      v{a.version}{" "}
                      <Badge tone={a.builtin ? "neutral" : "ok"}>
                        {a.builtin ? "library" : "edited"}
                      </Badge>
                    </td>
                    <td className="text-[var(--text-secondary)]">{a.description}</td>
                    <td className="text-right">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => void openAdapterEditor(a.name)}
                      >
                        <FileCode className="h-3.5 w-3.5" />
                        {canManage ? "View / Edit" : "View"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="border-t border-[var(--border-default)] pt-4 space-y-3">
            <div className="text-xs font-semibold text-[var(--text-primary)]">Try a body</div>
            <div className="virca-field-row">
              <div className="w-44">
                <Label htmlFor="adapter-test-adapter">Adapter</Label>
                <Select
                  id="adapter-test-adapter"
                  value={testAdapterName}
                  onChange={(e) => {
                    const next = e.target.value;
                    setTestAdapterName(next);
                    setTestBodyText(ALERT_SAMPLES[next] || ALERT_SAMPLES.generic);
                  }}
                >
                  {adapterNames.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="w-44">
                <Label htmlFor="adapter-test-source">Or source overrides</Label>
                <Select
                  id="adapter-test-source"
                  value={testSourceName}
                  onChange={(e) => setTestSourceName(e.target.value)}
                >
                  <option value="">(none)</option>
                  {sources.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name}
                    </option>
                  ))}
                </Select>
              </div>
              <Button variant="primary" disabled={testBusy} onClick={() => void runAdapterTest()}>
                <Play className="h-3.5 w-3.5" />
                {testBusy ? "Testing..." : "Run test"}
              </Button>
            </div>
            <div>
              <Label htmlFor="adapter-test-body">Sample JSON payload</Label>
              <Textarea
                id="adapter-test-body"
                rows={5}
                value={testBodyText}
                onChange={(e) => setTestBodyText(e.target.value)}
              />
            </div>
            <FieldError message={testErr} />
            {testResults && (
              <div
                data-testid="adapter-test-output"
                className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 space-y-2 text-xs"
              >
                {testResults.length === 0 ? (
                  <p className="m-0 text-[var(--text-muted)]">No alerts produced.</p>
                ) : (
                  testResults.map((res, idx) => (
                    <div
                      key={idx}
                      className="rounded-md border border-[var(--border-default)] bg-[var(--bg-surface)] p-2.5 space-y-1"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityPill severity={res.alert.severity} />
                        <strong>{res.alert.name}</strong>
                        {res.alert.host && (
                          <span className="text-[var(--text-secondary)]">on {res.alert.host}</span>
                        )}
                        <Badge>{res.alert.status}</Badge>
                      </div>
                      <div className="font-mono text-[11px] text-[var(--text-muted)]">
                        fingerprint {res.fingerprint} · group key{" "}
                        {res.group_key || "(none: alone)"} · VIRCA host{" "}
                        {res.matched_host ? res.matched_host.hostname : "no match"}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--text-secondary)]">
                        labels {JSON.stringify(res.alert.labels || {})}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </CardBody>
      </Card>

      <Dialog
        open={createOpen}
        onOpenChange={(v) => {
          if (!v && !createBusy) setCreateOpen(false);
        }}
        title="New event source"
        description="Creates an inbound monitoring webhook source and returns its one-time vevt_ token."
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={createBusy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void handleCreateSource()} disabled={createBusy}>
              {createBusy ? "Creating..." : "Create"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="evt-src-name">Source name</Label>
            <Input
              id="evt-src-name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="whatap_shop"
              pattern="[a-z0-9_]+"
            />
          </div>
          <div>
            <Label htmlFor="evt-src-adapter">Adapter</Label>
            <Select
              id="evt-src-adapter"
              value={newAdapter}
              onChange={(e) => setNewAdapter(e.target.value)}
            >
              {adapterNames.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="evt-src-groupby">Group key (optional, comma separated)</Label>
            <Input
              id="evt-src-groupby"
              value={newGroupBy}
              onChange={(e) => setNewGroupBy(e.target.value)}
              placeholder={(stSettings?.group_by || []).join(", ")}
            />
          </div>
          <div>
            <Label htmlFor="evt-src-secret">HMAC secret (optional; not for WhaTap)</Label>
            <Input
              id="evt-src-secret"
              type="password"
              autoComplete="off"
              value={newSecret}
              onChange={(e) => setNewSecret(e.target.value)}
            />
          </div>
          <FieldError message={createErr} />
        </div>
      </Dialog>

      <Dialog
        open={Boolean(editAdapterName)}
        onOpenChange={(v) => {
          if (!v && !adapterSaveBusy) setEditAdapterName(null);
        }}
        title={editAdapterName ? `Adapter: ${editAdapterName} (v${adapterVersion})` : "Adapter YAML"}
        description={
          canManage
            ? "Saving creates a new custom version of this adapter YAML."
            : "Read-only adapter definition."
        }
        maxWidth="max-w-2xl"
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => setEditAdapterName(null)}
              disabled={adapterSaveBusy}
            >
              Close
            </Button>
            {canManage && (
              <Button
                variant="primary"
                onClick={() => void saveAdapterYaml()}
                disabled={adapterLoading || adapterSaveBusy}
              >
                {adapterSaveBusy ? "Saving..." : "Save adapter"}
              </Button>
            )}
          </>
        }
      >
        {adapterLoading ? (
          <Skeleton className="h-48 w-full" />
        ) : (
          <div className="space-y-3">
            <Textarea
              aria-label="Adapter YAML"
              rows={16}
              readOnly={!canManage}
              value={adapterYaml}
              onChange={(e) => setAdapterYaml(e.target.value)}
            />
            <FieldError message={adapterErr} />
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(v) => {
          if (!v && !revokeBusy) setRevokeTarget(null);
        }}
        title={revokeTarget ? `Revoke event source ${revokeTarget}?` : "Revoke event source?"}
        description="Events sent with this source's token will be refused immediately."
        confirmLabel="Revoke source"
        confirmVariant="danger"
        busy={revokeBusy}
        onConfirm={handleConfirmRevoke}
      />
    </div>
  );
}
