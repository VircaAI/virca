// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, Copy, FileCode, Play, Plus, RefreshCw, Webhook } from "lucide-react";
import { type KeyboardEvent, useMemo, useState } from "react";
import { api, appOriginPath } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge, SeverityPill } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { TabContent, Tabs } from "../../../components/ui/Tabs";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate, useHashRoute } from "../../../router/hashRouter";

/** Where a sender puts its HMAC-SHA256 signature of the body (checked when the source has a secret). */
export interface SignatureConfig {
  header: string;
  format: string;
  list: boolean;
}

/** How a source's events become incidents and who closes them. */
export interface Receive {
  mode: "alerts" | "incidents";
  close: "sender" | "manual";
}

interface EventSource {
  name: string;
  channel: string;
  adapter: string;
  /** In effect: the source's own settings, else its adapter's. */
  receive?: Receive;
  /** A VIRCA channel (book events, AI schedule findings), not a tool's webhook: its settings are fixed. */
  builtin?: boolean;
  /** Built-in sources are switched off instead of revoked; off, their events are dropped. */
  enabled?: boolean;
  overrides: {
    rate_per_sec?: number;
    rate_burst?: number;
    fingerprint_by?: string[];
    mode?: Receive["mode"];
    close?: Receive["close"];
    signature?: SignatureConfig;
  };
  config: {
    signed?: boolean;
    url?: string;
    /** vevt_… and the token's last 4 characters. */
    token_hint?: string;
  };
  created_by: string;
  created_ms: number;
  last_ms: number;
}

interface EventAdapterSummary {
  name: string;
  version: number;
  description: string;
  /** What a source using it gets unless it says otherwise; `incidents`: it can read sender incidents. */
  defaults?: (Receive & { incidents: boolean; signature?: SignatureConfig | null }) | null;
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
  };
  queued: number;
  waiting_alerts: number;
  dead: DeadEvent[];
  last_tick_ms: number;
  last_tick_took_ms: number;
  parsed_total: number;
  incidents_total: number;
  rejected_rate_total: number;
  rejected_full_total: number;
  settings: {
    tick_sec: number;
    session_gap_min: number;
    session_max_hours: number;
    reopen_min: number;
    fingerprint_by: string[];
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
  /** The cluster it would join: its action group and host (null in incidents mode). */
  cluster: { by: Record<string, string> } | null;
  /** Incidents mode: the sender's incident it updates (no clustering). */
  incident?: { key: string; state: string; name: string; url: string; actor: string; attrs: Record<string, string> };
  note?: string;
  matched_host: { vid: string; hostname: string; group: string } | null;
}

/** A token just issued (at create or reissue): shown once, while the source's detail is open. */
interface IssuedToken {
  name: string;
  token: string;
  url: string;
  secret: string;
}

type DetailTab = "connection" | "receiving";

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
  // The example always posts the generic shape; a source's own adapter may expect another body.
  void adapterName;
  const sample = ALERT_SAMPLES.generic;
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


  // Source creation & revocation
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newAdapter, setNewAdapter] = useState("generic");
  const [newReceive, setNewReceive] = useState<Receive>({ mode: "alerts", close: "sender" });
  const [newSecret, setNewSecret] = useState("");
  const [newSig, setNewSig] = useState<SignatureConfig>({ header: "", format: "sha256=<hex>", list: false });
  // The open source is in the hash (#settings/event/<name>), so reload and back keep it.
  const route = useHashRoute();
  const selected = route.view === "settings" && route.segments[0] === "event" ? (route.segments[1] ?? null) : null;
  const [tab, setTab] = useState<DetailTab>("connection");
  /** A secret the person typed in this session's form: the only one the curl example may show. */
  const [typed, setTyped] = useState<{ name: string; secret: string } | null>(null);
  const [createBusy, setCreateBusy] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);
  const [issued, setIssued] = useState<IssuedToken | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [reissueTarget, setReissueTarget] = useState<string | null>(null);
  const [reissueBusy, setReissueBusy] = useState(false);
  const [toggleBusy, setToggleBusy] = useState<string | null>(null);

  // Curl example
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedExample, setCopiedExample] = useState(false);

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
  const [testAdapterName, setTestAdapterName] = useState("generic");
  const [testSourceName, setTestSourceName] = useState("");
  const [testBodyText, setTestBodyText] = useState(ALERT_SAMPLES.generic);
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



  /** The receiving settings an adapter gives (alerts, sender for `native` and unknown ones). */
  function adapterDefaults(name: string): Receive {
    const d = (adaptersQ.data?.adapters ?? []).find((a) => a.name === name)?.defaults;
    return { mode: d?.mode ?? "alerts", close: d?.close ?? "sender" };
  }

  /** Picking a preset fills mode and close from its adapter; they stay editable. */
  function pickAdapter(name: string) {
    setNewAdapter(name);
    setNewReceive(adapterDefaults(name));
  }

  const adapterNames = useMemo(() => {
    const list = (adaptersQ.data?.adapters ?? []).map((a) => a.name);
    if (!list.includes("native")) list.push("native");
    return list;
  }, [adaptersQ.data]);

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    void qc.invalidateQueries({ queryKey: ["settings", "event-adapters"] });
    void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
  }



  /** Opens a source's detail (webhook or built-in) and puts it in the hash. */
  function openDetail(src: EventSource, next: DetailTab = "connection") {
    setTab(next);
    navigate(`settings/event/${encodeURIComponent(src.name)}`);
  }

  function closeDetail() {
    // A token and a typed secret are shown once: closing the detail forgets them.
    setIssued(null);
    setTyped(null);
    navigate("settings/event");
  }

  async function handleCreateSource() {
    setCreateBusy(true);
    setCreateErr(null);
    try {
      const r = await api.post<{ name: string; token: string; url: string; adapter: string }>(
        "/api/event-sources",
        {
          name: newName.trim(),
          adapter: newAdapter,
          channel: "webhook",
          config: { secret: newSecret.trim() },
          overrides: {
            ...receiveOverrides(newReceive, adapterDefaults(newAdapter)),
            ...(newSig.header.trim() ? { signature: { ...newSig, header: newSig.header.trim() } } : {}),
          },
        },
      );
      setIssued({ name: r.name, token: r.token, url: r.url, secret: newSecret.trim() });
      setCreateOpen(false);
      // Straight to its connection; the token and a filled example stay on top until closed.
      setTab("connection");
      navigate(`settings/event/${encodeURIComponent(r.name)}`);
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
      closeDetail();
      void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revoke event source", "error");
    } finally {
      setRevokeBusy(false);
    }
  }

  async function handleConfirmReissue() {
    if (!reissueTarget) return;
    setReissueBusy(true);
    try {
      const r = await api.post<{ name: string; token: string; url: string }>(
        `/api/event-sources/${encodeURIComponent(reissueTarget)}/token`,
      );
      setIssued({ name: r.name, token: r.token, url: r.url, secret: "" });
      toast.push(`Issued a new token for ${r.name}; the old one no longer works.`, "ok");
      setReissueTarget(null);
      void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to issue a new token", "error");
    } finally {
      setReissueBusy(false);
    }
  }

  async function toggleBuiltin(name: string, on: boolean) {
    setToggleBusy(name);
    try {
      await api.post(`/api/event-sources/${encodeURIComponent(name)}/${on ? "enable" : "disable"}`);
      toast.push(on ? `${name} is on.` : `${name} is off: its events are dropped.`, "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to switch the source", "error");
    } finally {
      setToggleBusy(null);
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
  const builtins = sources.filter((s) => s.builtin);
  const webhooks = sources.filter((s) => !s.builtin);
  const open = selected ? (webhooks.find((s) => s.name === selected) ?? null) : null;
  const openBuiltin = selected ? (builtins.find((s) => s.name === selected) ?? null) : null;
  const shownToken = issued && open && issued.name === open.name ? issued : null;
  // Never a stored secret: only one typed in this session, else a placeholder.
  const typedSecret = shownToken?.secret || (typed && open && typed.name === open.name ? typed.secret : "");
  const curlSecret = typedSecret || (open?.config?.signed ? "<secret>" : "");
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
                Adapters normalize each event into alerts; alerts cluster by their action group and host in a session that
                ends after 10 min without alerts, and the incident agent forms incidents from the clusters.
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
              onClick={() => navigate("incident-agent")}
              className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0"
            >
              Incident agent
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
              Queued: <strong>{status.queued}</strong> · Alerts waiting:{" "}
              <strong>{status.waiting_alerts}</strong> · Last tick:{" "}
              <strong>
                {status.last_tick_ms
                  ? `${ago(status.last_tick_ms)} (${status.last_tick_took_ms} ms)`
                  : "never"}
              </strong>{" "}
              · Refused: {status.rejected_rate_total} rate, {status.rejected_full_total} queue full
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <ProcessorSwitch on={status.processor.enabled} canEdit={me.permissions.includes("incident.processor")} onSaved={refreshAll} />
            <Button variant="ghost" onClick={refreshAll} className="ml-auto">
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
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
          <div>
            <CardTitle>Built-in sources</CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              Events VIRCA makes itself, clustered like any other alerts; off, a source&apos;s events are dropped.
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Built-in sources" tabIndex={0}>
            <table className="virca-table" aria-label="Built-in sources">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>What</th>
                  <th>Enabled</th>
                  <th>Last event</th>
                </tr>
              </thead>
              <tbody>
                {builtins.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-xs text-[var(--text-muted)]">
                      None yet: a built-in source appears with its first event.
                    </td>
                  </tr>
                ) : (
                  builtins.map((src) => (
                    <tr key={src.name} {...rowOpen(src.name, () => openDetail(src))}>
                      <td className="font-mono font-semibold">{src.name}</td>
                      <td className="text-xs text-[var(--text-secondary)]">
                        {String((src.config as { built_in?: string }).built_in ?? "")}
                      </td>
                      <td onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                        <Switch
                          checked={src.enabled !== false}
                          disabled={!canManage || toggleBusy !== null}
                          label={`${src.name} enabled`}
                          onChange={(on) => void toggleBuiltin(src.name, on)}
                        />
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">{src.last_ms ? ago(src.last_ms) : "never"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Webhook sources</CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              One per tool, each with its own token. Open one for its URL and token and how it receives. When a source&apos;s
              alerts open an incident without the agent is the source&apos;s{" "}
              <a className="text-[var(--accent)] hover:underline" href="#incident-guide">incident guide</a> (open).
            </p>
          </div>
          {canManage && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setNewName("");
                pickAdapter(adapterNames.includes("generic") ? "generic" : adapterNames[0] || "generic");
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
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Webhook sources" tabIndex={0}>
            <table className="virca-table" aria-label="Webhook sources">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Adapter</th>
                  <th>Receiving</th>
                  <th>Signature</th>
                  <th>Last event</th>
                </tr>
              </thead>
              <tbody>
                {webhooks.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-xs text-[var(--text-muted)]">
                      No webhook sources yet.
                    </td>
                  </tr>
                ) : (
                  webhooks.map((src) => (
                    <tr key={src.name} {...rowOpen(src.name, () => openDetail(src))}>
                      <td className="font-mono font-semibold">{src.name}</td>
                      <td className="font-mono">{src.adapter}</td>
                      <td className="text-xs">{src.receive ? receiveText(src.receive) : "—"}</td>
                      <td>
                        {src.config?.signed ? (
                          <Badge tone="ok">HMAC{src.overrides?.signature ? ` · ${src.overrides.signature.header}` : ""}</Badge>
                        ) : (
                          <Badge>token only</Badge>
                        )}
                      </td>
                      <td className="text-xs text-[var(--text-muted)]">{src.last_ms ? ago(src.last_ms) : "never"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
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
                      {res.incident ? (
                        <div className="font-mono text-[11px] text-[var(--text-muted)]">
                          sender incident {res.incident.key || "(no id)"} · state {res.incident.state || "unchanged"} · incident{" "}
                          {res.incident.name}
                          {res.incident.actor && ` · by ${res.incident.actor}`} · {res.note}
                        </div>
                      ) : (
                        <div className="font-mono text-[11px] text-[var(--text-muted)]">
                          fingerprint {res.fingerprint} · cluster {res.cluster ? JSON.stringify(res.cluster.by) : "none"}{" "}
                          · VIRCA host {res.matched_host ? res.matched_host.hostname : "no match"}
                        </div>
                      )}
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
              placeholder="prod_monitoring"
              pattern="[a-z0-9_]+"
            />
          </div>
          <div>
            <Label htmlFor="evt-src-adapter">Preset (adapter)</Label>
            <Select id="evt-src-adapter" value={newAdapter} onChange={(e) => pickAdapter(e.target.value)}>
              {adapterNames.map((a) => (
                <option key={a} value={a}>
                  {PRESET_LABELS[a] ?? a}
                </option>
              ))}
            </Select>
          </div>
          <ReceiveFields value={newReceive} onChange={setNewReceive} idPrefix="evt-src" />
          <div>
            <Label htmlFor="evt-src-secret">HMAC secret (optional; only for tools that sign their requests)</Label>
            <Input
              id="evt-src-secret"
              type="password"
              autoComplete="off"
              value={newSecret}
              onChange={(e) => setNewSecret(e.target.value)}
            />
          </div>
          <SignatureFields value={newSig} onChange={setNewSig} idPrefix="evt-src" />
          <FieldError message={createErr} />
        </div>
      </Dialog>

      <Dialog
        open={Boolean(open)}
        onOpenChange={(v) => {
          if (!v) closeDetail();
        }}
        title={open ? `Webhook source ${open.name}` : "Webhook source"}
        description={open ? `Adapter ${open.adapter}${open.receive ? ` · ${receiveText(open.receive)}` : ""}` : undefined}
        maxWidth="max-w-3xl"
        footer={
          <Button variant="secondary" onClick={closeDetail}>
            Close
          </Button>
        }
      >
        {open && (
          <div className="space-y-3" data-testid="source-detail">
            {shownToken && (
              <div
                data-testid="event-created-token-banner"
                className="rounded-lg border border-[var(--accent)] bg-[var(--accent-soft)]/30 p-3.5 space-y-2"
              >
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  Token for <code className="font-mono">{shownToken.name}</code> (shown only once: enter it in the tool now)
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <pre className="m-0 flex-1 rounded-md border border-[var(--border-default)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-xs break-all">
                    {shownToken.token}
                  </pre>
                  <Button size="sm" variant="secondary" onClick={() => copyText(shownToken.token, "token")}>
                    {copiedToken ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedToken ? "Copied" : "Copy"}
                  </Button>
                </div>
                <div className="text-xs text-[var(--text-secondary)]">
                  URL:{" "}
                  <code className="font-mono">
                    {appOriginPath()}
                    {shownToken.url}
                  </code>{" "}
                  · the Connection tab has a curl example with it filled in.
                </div>
              </div>
            )}
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as DetailTab)}
              items={[
                { value: "connection", label: "Connection" },
                { value: "receiving", label: "Receiving" },
              ]}
              className="space-y-3"
            >
              <TabContent value="connection" className="space-y-3 px-3 py-3">
                <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
                  <dt className="text-[var(--text-muted)]">URL</dt>
                  <dd className="m-0 font-mono break-all">
                    {appOriginPath()}
                    {open.config?.url ?? `/api/hook/event/${open.name}`}
                  </dd>
                  <dt className="text-[var(--text-muted)]">Token</dt>
                  <dd className="m-0 font-mono" data-testid="token-hint">
                    {open.config?.token_hint || "vevt_…"}
                  </dd>
                  <dt className="text-[var(--text-muted)]">Signature</dt>
                  <dd className="m-0">
                    {open.config?.signed
                      ? `HMAC-SHA256 in ${open.overrides?.signature?.header ?? "X-Virca-Signature"}`
                      : "none (token only)"}
                  </dd>
                </dl>
                {canManage && (
                  <div>
                    <Button size="sm" variant="secondary" onClick={() => setReissueTarget(open.name)}>
                      <RefreshCw className="h-3.5 w-3.5" />
                      Issue new token
                    </Button>
                  </div>
                )}
                <div className="virca-stack">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-[var(--text-primary)]">Sending an event</span>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        copyText(
                          buildEventCurlExample(
                            open.name,
                            shownToken?.token ?? "<token>",
                            curlSecret,
                            open.adapter,
                          ),
                          "example",
                        )
                      }
                    >
                      {copiedExample ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedExample ? "Copied" : "Copy"}
                    </Button>
                  </div>
                  <pre
                    data-testid="event-curl-example"
                    className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre-wrap break-all"
                  >
                    {buildEventCurlExample(
                      open.name,
                      shownToken?.token ?? "<token>",
                      curlSecret,
                      open.adapter,
                    )}
                  </pre>
                  <p className="m-0 text-xs text-[var(--text-muted)]">
                    Responses: <strong>202</strong> queued, 401 token/signature, 413 too large, 429 rate limited, 503
                    queue full.
                  </p>
                </div>
              </TabContent>
              <TabContent value="receiving" className="space-y-3 px-3 py-3">
                <SourceSettingsForm
                  key={`${open.name}:${open.adapter}:${JSON.stringify(open.overrides)}:${open.config?.signed}`}
                  src={open}
                  adapters={adapters}
                  adapterNames={adapterNames}
                  globals={stSettings}
                  canManage={canManage}
                  onSaved={(secret) => {
                    if (secret !== undefined) setTyped(secret ? { name: open.name, secret } : null);
                    void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
                  }}
                />
              </TabContent>
            </Tabs>
            {canManage && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-default)] pt-3">
                <span className="text-xs text-[var(--text-muted)]">
                  Revoking refuses its token at once.
                </span>
                <Button size="sm" variant="danger" onClick={() => setRevokeTarget(open.name)}>
                  Revoke
                </Button>
              </div>
            )}
          </div>
        )}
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

      <Dialog
        open={Boolean(openBuiltin)}
        onOpenChange={(v) => {
          if (!v) closeDetail();
        }}
        title={openBuiltin ? `Built-in source ${openBuiltin.name}` : "Built-in source"}
        description={openBuiltin ? String((openBuiltin.config as { built_in?: string }).built_in ?? "") : undefined}
        footer={
          <Button variant="secondary" onClick={closeDetail}>
            Close
          </Button>
        }
      >
        {openBuiltin && <BuiltinDetail src={openBuiltin} canManage={canManage} busy={toggleBusy !== null} onToggle={(on) => void toggleBuiltin(openBuiltin.name, on)} />}
      </Dialog>

      <ConfirmDialog
        open={Boolean(reissueTarget)}
        onOpenChange={(v) => {
          if (!v && !reissueBusy) setReissueTarget(null);
        }}
        title={reissueTarget ? `Issue a new token for ${reissueTarget}?` : "Issue a new token?"}
        description="The current token stops working immediately; update the sending tool with the new one."
        confirmLabel="Issue new token"
        confirmVariant="danger"
        busy={reissueBusy}
        onConfirm={handleConfirmReissue}
      />
    </div>
  );
}

/** A table row that opens a detail: clickable and reachable with the keyboard (Enter or Space). */
function rowOpen(name: string, open: () => void) {
  return {
    tabIndex: 0,
    "aria-label": `Open ${name}`,
    className: "cursor-pointer hover:bg-[var(--bg-subtle)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--accent)]",
    onClick: open,
    onKeyDown: (e: KeyboardEvent) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
      }
    },
  };
}

/** A built-in source: on or off, its last event and its alerts of the last 7 days. */
function BuiltinDetail({ src, canManage, busy, onToggle }: { src: EventSource; canManage: boolean; busy: boolean; onToggle: (on: boolean) => void }) {
  const recentQ = useQuery({
    queryKey: ["settings", "event-sources", src.name, "recent"],
    queryFn: () => api.get<{ alerts_7d: number }>(`/api/event-sources/${encodeURIComponent(src.name)}/recent`),
  });
  return (
    <div className="space-y-3 text-xs" data-testid="builtin-detail">
      <dl className="m-0 grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-2">
        <dt className="text-[var(--text-muted)]">Enabled</dt>
        <dd className="m-0">
          <Switch checked={src.enabled !== false} disabled={!canManage || busy} label={`${src.name} enabled`} onChange={onToggle} />
        </dd>
        <dt className="text-[var(--text-muted)]">Last event</dt>
        <dd className="m-0">{src.last_ms ? `${ago(src.last_ms)} (${when(src.last_ms)})` : "never"}</dd>
        <dt className="text-[var(--text-muted)]">Alerts, 7 days</dt>
        <dd className="m-0" data-testid="builtin-recent">{recentQ.data ? recentQ.data.alerts_7d : "…"}</dd>
      </dl>
      <p className="m-0 text-[var(--text-muted)]">
        Off, its events are dropped. Its alerts cluster like any other; it has no token.
      </p>
    </div>
  );
}


/** The adapter's (or the global) default next to a field, with a reset when the field differs. */
function DefaultNote({ text, differs, onReset, what }: { text: string; differs: boolean; onReset: () => void; what: string }) {
  return (
    <span className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
      {what} default: <span className="font-mono">{text}</span>
      {differs && (
        <button
          type="button"
          className="cursor-pointer border-0 bg-transparent p-0 text-[var(--accent)] hover:underline"
          aria-label={`Reset ${what} to the default`}
          onClick={onReset}
        >
          reset
        </button>
      )}
    </span>
  );
}

const numOrUndef = (s: string) => (s.trim() === "" ? undefined : Number(s));
const NO_SIG: SignatureConfig = { header: "", format: "sha256=<hex>", list: false };

/**
 * Everything a webhook source can change but its name and token: adapter, receiving, signature,
 * secret (write-only) and intake limits. The overrides are sent whole; a field at its default is
 * left out, so the source follows the adapter (or the global setting) again.
 */
export function SourceSettingsForm({ src, adapters, adapterNames, globals, canManage, onSaved }: {
  src: EventSource;
  adapters: EventAdapterSummary[];
  adapterNames: string[];
  globals: Partial<IncidentStatusResponse["settings"]> | undefined;
  canManage: boolean;
  /** After a save: the secret typed in this form ("" removed, undefined untouched). */
  onSaved: (secret?: string) => void;
}) {
  const toast = useToast();
  const defaultsOf = (name: string) => adapters.find((a) => a.name === name)?.defaults ?? null;
  const recvDefaults = (name: string): Receive => {
    const d = defaultsOf(name);
    return { mode: d?.mode ?? "alerts", close: d?.close ?? "sender" };
  };
  const ov = src.overrides ?? {};
  const [adapterName, setAdapterName] = useState(src.adapter);
  const [receive, setReceive] = useState<Receive>(src.receive ?? recvDefaults(src.adapter));
  const [gen, setGen] = useState(0);
  const [sig, setSig] = useState<SignatureConfig>(ov.signature ?? NO_SIG);
  const [secretMode, setSecretMode] = useState<"keep" | "set" | "remove">("keep");
  const [secret, setSecret] = useState("");
  const [rate, setRate] = useState(ov.rate_per_sec?.toString() ?? "");
  const [burst, setBurst] = useState(ov.rate_burst?.toString() ?? "");
  const [fp, setFp] = useState((ov.fingerprint_by ?? []).join(", "));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const d = recvDefaults(adapterName);
  const dSig = defaultsOf(adapterName)?.signature ?? null;
  const incidentsOk = Boolean(defaultsOf(adapterName)?.incidents);
  const id = (x: string) => `edit-src-${x}`;

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const fingerprint = fp.split(",").map((x) => x.trim()).filter(Boolean);
      const body: Record<string, unknown> = {
        adapter: adapterName,
        ...receiveOverrides(receive, d),
        ...(sig.header.trim() ? { signature: { ...sig, header: sig.header.trim() } } : {}),
        ...(numOrUndef(rate) !== undefined ? { rate_per_sec: numOrUndef(rate) } : {}),
        ...(numOrUndef(burst) !== undefined ? { rate_burst: numOrUndef(burst) } : {}),
        ...(fingerprint.length ? { fingerprint_by: fingerprint } : {}),
        ...(secretMode === "set" ? { secret: secret.trim() } : secretMode === "remove" ? { secret: "" } : {}),
      };
      await api.patch(`/api/event-sources/${encodeURIComponent(src.name)}`, body);
      toast.push(`Saved ${src.name}.`, "ok");
      onSaved(secretMode === "set" ? secret.trim() : secretMode === "remove" ? "" : undefined);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save the source");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3" data-testid="edit-source">
      <p className="m-0 text-xs text-[var(--text-muted)]">
        Everything but the name and the token (Connection: Issue new token). A field at its default follows the adapter
        or the global setting.
      </p>
      <div>
        <Label htmlFor={id("adapter")}>Adapter</Label>
        <Select
          id={id("adapter")}
          value={adapterName}
          disabled={!canManage}
          onChange={(e) => {
            // Values left at the old adapter's defaults follow the new adapter's.
            const next = recvDefaults(e.target.value);
            setReceive({
              mode: receive.mode === d.mode ? next.mode : receive.mode,
              close: receive.close === d.close ? next.close : receive.close,
            });
            setGen((g) => g + 1);
            setAdapterName(e.target.value);
          }}
        >
          {adapterNames.map((a) => (
            <option key={a} value={a}>
              {PRESET_LABELS[a] ?? a}
            </option>
          ))}
        </Select>
        {adapterName !== src.adapter && (
          <p className="m-0 mt-1 text-[11px] text-[var(--text-secondary)]" data-testid="adapter-change-warning">
            <AlertTriangle className="mr-1 inline h-3 w-3 text-[var(--warn,#b45309)]" />
            Another adapter maps the tool&apos;s events differently: alert fields and fingerprints change, so new alerts may
            not join open incidents.
            {receive.mode === "incidents" && !incidentsOk && " Incidents mode needs an adapter with an incident: mapping; this one has none."}
          </p>
        )}
      </div>
      <ReceiveFields key={gen} value={receive} onChange={setReceive} idPrefix="edit-src" />
      <div className="flex flex-wrap gap-x-4">
        <DefaultNote what="Mode" text={d.mode} differs={receive.mode !== d.mode} onReset={() => setReceive({ ...receive, mode: d.mode })} />
        <DefaultNote what="Closed by" text={d.close} differs={receive.close !== d.close} onReset={() => setReceive({ ...receive, close: d.close })} />
      </div>
      <SignatureFields value={sig} onChange={setSig} idPrefix="edit-src" />
      <DefaultNote
        what="Signature"
        text={dSig ? `${dSig.header} ${dSig.format}` : "X-Virca-Signature sha256=<hex>"}
        differs={sig.header.trim() !== ""}
        onReset={() => setSig(NO_SIG)}
      />
      <fieldset className="m-0 space-y-1.5 rounded-lg border border-[var(--line-subtle)] p-2 text-xs">
        <legend className="px-1 font-medium text-[var(--text-secondary)]">
          HMAC secret: {src.config?.signed ? "set" : "none"} (never shown)
        </legend>
        <div className="flex flex-wrap gap-3">
          {(["keep", "set", "remove"] as const).map((m) => (
            <label key={m} className="flex items-center gap-1">
              <input
                type="radio"
                name={id("secret-mode")}
                checked={secretMode === m}
                disabled={!canManage || (m === "remove" && !src.config?.signed)}
                onChange={() => setSecretMode(m)}
              />
              {m === "keep" ? "Keep" : m === "set" ? (src.config?.signed ? "Replace" : "Set") : "Remove"}
            </label>
          ))}
        </div>
        {secretMode === "set" && (
          <div>
            <Label htmlFor={id("secret")}>New secret</Label>
            <Input id={id("secret")} type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} />
          </div>
        )}
      </fieldset>
      <div className="grid gap-2 sm:grid-cols-2">
        <div>
          <Label htmlFor={id("rate")}>Rate (events per second)</Label>
          <Input id={id("rate")} inputMode="decimal" placeholder={String(globals?.rate_per_sec ?? "")} value={rate} onChange={(e) => setRate(e.target.value)} />
          <DefaultNote what="Rate" text={String(globals?.rate_per_sec ?? "global")} differs={rate !== ""} onReset={() => setRate("")} />
        </div>
        <div>
          <Label htmlFor={id("burst")}>Burst</Label>
          <Input id={id("burst")} inputMode="decimal" placeholder={String(globals?.rate_burst ?? "")} value={burst} onChange={(e) => setBurst(e.target.value)} />
          <DefaultNote what="Burst" text={String(globals?.rate_burst ?? "global")} differs={burst !== ""} onReset={() => setBurst("")} />
        </div>
        <div>
          <Label htmlFor={id("fp")}>Fingerprint by</Label>
          <Input id={id("fp")} placeholder={(globals?.fingerprint_by ?? []).join(", ")} value={fp} onChange={(e) => setFp(e.target.value)} />
          <DefaultNote what="Fingerprint" text={(globals?.fingerprint_by ?? []).join(", ") || "the adapter's"} differs={fp.trim() !== ""} onReset={() => setFp("")} />
        </div>
      </div>
      <FieldError message={error} />
      {canManage && (
        <div className="flex justify-end">
          <Button variant="primary" onClick={() => void save()} disabled={busy || (secretMode === "set" && !secret.trim())}>
            {busy ? "Saving..." : "Save"}
          </Button>
        </div>
      )}
    </div>
  );
}

/** Friendly names for the built-in adapters in the source form's preset picker. */
export const PRESET_LABELS: Record<string, string> = {
  alertmanager: "Alertmanager (alerts)",
  grafana: "Grafana (alerts)",
  whatap: "WhaTap (alerts)",
  "incident-webhook": "Incident webhook: incidents with state changes, any tool (incidents)",
  generic: "Generic webhook (alerts)",
  native: "Native common form (alerts)",
};

/** A source's receiving settings in a few words. */
export function receiveText(r: Receive): string {
  const parts = [r.mode, `close: ${r.close}`];
  return parts.join(" · ");
}

/** What the source must say for itself: only what differs from its adapter's defaults. */
export function receiveOverrides(r: Receive, d: Receive): Partial<Receive> {
  const out: Partial<Receive> = {};
  if (r.mode !== d.mode) out.mode = r.mode;
  if (r.close !== d.close) out.close = r.close;
  return out;
}

/** Turns the incident processor on or off (incident.processor). */
function ProcessorSwitch({ on, canEdit, onSaved }: { on: boolean; canEdit: boolean; onSaved: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const flip = async (next: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await api.put("/api/incident-processor", { enabled: next });
      toast.push(`Incident processor ${next ? "on" : "off"}.`, "ok");
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save the processor");
    } finally {
      setBusy(false);
    }
  };
  return (
    <span className="inline-flex items-center gap-2">
      <Switch checked={on} disabled={!canEdit || busy} label="Incident processor" onChange={(v) => void flip(v)} />
      <span className="text-[var(--text-secondary)]">Incident processor {on ? "on" : "off"}</span>
      {error && <span className="text-[var(--danger)]">{error}</span>}
    </span>
  );
}

/** Mode and close, as filled by the preset and editable. */
function ReceiveFields({ value, onChange, idPrefix }: { value: Receive; onChange: (r: Receive) => void; idPrefix: string }) {
  const id = (x: string) => `${idPrefix}-${x}`;
  return (
    <div className="space-y-2 rounded-lg border border-[var(--line-subtle)] p-2" data-testid="receive-fields">
      <div className="grid gap-2 sm:grid-cols-2">
        <div>
          <Label htmlFor={id("mode")}>Mode</Label>
          <Select id={id("mode")} value={value.mode} onChange={(e) => onChange({ ...value, mode: e.target.value as Receive["mode"] })}>
            <option value="alerts">alerts (clustered)</option>
            <option value="incidents">incidents (one each)</option>
          </Select>
        </div>
        <div>
          <Label htmlFor={id("close")}>Closed by</Label>
          <Select id={id("close")} value={value.close} onChange={(e) => onChange({ ...value, close: e.target.value as Receive["close"] })}>
            <option value="sender">the sender (its resolve)</option>
            <option value="manual">manual (people or the incident agent)</option>
          </Select>
        </div>
      </div>
      <p className="m-0 text-[11px] text-[var(--text-muted)]">
        {value.mode === "incidents"
          ? "The tool's own incidents: no clustering, one VIRCA incident per incident of the tool, updated by its later messages."
          : "Alerts cluster by action group and host; the incident agent forms incidents."}{" "}
        {value.close === "manual"
          ? "The tool's resolves close nothing: people or the incident agent close incidents."
          : "The tool's resolve closes the incident."}
      </p>
    </div>
  );
}

/** Where a tool puts its HMAC-SHA256 signature, under an Advanced disclosure (checked only with a secret). */
function SignatureFields({ value, onChange, idPrefix }: { value: SignatureConfig; onChange: (s: SignatureConfig) => void; idPrefix: string }) {
  const id = (x: string) => `${idPrefix}-${x}`;
  return (
    <details className="rounded-lg border border-[var(--line-subtle)] p-2 text-xs" data-testid="signature-fields">
      <summary className="cursor-pointer font-medium text-[var(--text-secondary)]">Advanced: signature header</summary>
      <div className="mt-2 grid gap-2 sm:grid-cols-3">
        <div className="sm:col-span-3 text-[11px] text-[var(--text-muted)]">
          Checked only when the source has a secret. Leave the header empty for the adapter&apos;s, else X-Virca-Signature or
          X-Hub-Signature-256 with sha256=&lt;hex&gt;.
        </div>
        <div>
          <Label htmlFor={id("sig-header")}>Signature header</Label>
          <Input id={id("sig-header")} placeholder="X-Signature" value={value.header} onChange={(e) => onChange({ ...value, header: e.target.value })} />
        </div>
        <div>
          <Label htmlFor={id("sig-format")}>Format</Label>
          <Input id={id("sig-format")} value={value.format} onChange={(e) => onChange({ ...value, format: e.target.value })} />
        </div>
        <label className="flex items-end gap-1.5 pb-2 text-[var(--text-secondary)]">
          <input type="checkbox" checked={value.list} onChange={(e) => onChange({ ...value, list: e.target.checked })} />
          several values (rotation)
        </label>
      </div>
    </details>
  );
}
