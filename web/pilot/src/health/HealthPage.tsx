// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError } from "../../../src/api/client";
import { Badge, type BadgeTone } from "../../../src/components/ui/Badge";
import { Button } from "../../../src/components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../src/components/ui/Card";
import { ErrorNotice } from "../../../src/components/ui/ErrorNotice";
import { when } from "../../../src/lib/format";
import { elapsed } from "../runs/RunsPage";
import { nodeHref, nodeIndex, vservGet, vservRoot } from "../vserv";

export interface Health {
  version: string;
  build: string;
  started_ms: number;
  uptime_ms: number;
  listen: string;
  data_dir: string;
  db_bytes: number;
  running: number;
  max_running: number;
  vserv: {
    mcp_url: string;
    health: { checked: boolean; ok?: boolean; latency_ms?: number; error?: string };
    last_contact: { ok_ms: number; error_ms: number; error: string };
  };
  cert: { state: "ok" | "expiring" | "expired" | "unknown"; subject?: string; fingerprint: string; not_after_ms?: number; days_left?: number };
  cert_warn_days: number;
}

const CERT_TONE: Record<Health["cert"]["state"], BadgeTone> = { ok: "ok", expiring: "warn", expired: "danger", unknown: "neutral" };

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[180px_minmax(0,1fr)] gap-3 py-1.5 text-xs border-b border-[var(--line-subtle)] last:border-0">
      <dt className="text-[var(--ink-3)]">{label}</dt>
      <dd className="m-0 text-[var(--ink-1)] [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

const mb = (b: number) => (b >= 1 << 20 ? `${(b / (1 << 20)).toFixed(1)} MiB` : `${(b / 1024).toFixed(0)} KiB`);

/** Every VPILOT of VSERV's pool, each asked for its health through VSERV. */
function Nodes() {
  const nodes = useQuery({
    queryKey: ["pilot", "health-nodes"],
    queryFn: async () => {
      const list = await vservGet<{ nodes: { index: number | null; name: string; addr: string; enabled: boolean }[] }>("/pilot/_nodes");
      return Promise.all(
        list.nodes.map(async (n) => {
          if (n.index === null) return { ...n, ok: false, error: n.enabled ? "not in use" : "disabled" };
          try {
            const res = await fetch(`${vservRoot()}pilot/${n.index}/healthz`, { credentials: "same-origin" });
            const body = (await res.json()) as { ok?: boolean; version?: string; running?: number; max_running?: number; error?: string };
            return { ...n, ok: res.ok && body.ok === true, ...body };
          } catch (e) {
            return { ...n, ok: false, error: e instanceof Error ? e.message : String(e) };
          }
        }),
      );
    },
    refetchInterval: 30_000,
  });
  if (!nodes.data || nodes.data.length < 2) return null;
  return (
    <Card>
      <CardHeader><CardTitle>VPILOT instances</CardTitle></CardHeader>
      <CardBody className="p-0">
        <table className="virca-table">
          <thead><tr><th>VPILOT</th><th>Address</th><th>State</th><th>Version</th><th>Runs</th></tr></thead>
          <tbody>
            {nodes.data.map((n) => (
              <tr key={n.name}>
                <td>
                  {n.index === null ? (
                    <span>{n.name}</span>
                  ) : (
                    <a href={nodeHref(n.index) + "#health"} className="text-[var(--accent)] hover:underline">
                      {n.name} <span className="text-[var(--ink-3)]">#{n.index}</span>{n.index === nodeIndex() ? " (this)" : ""}
                    </a>
                  )}
                </td>
                <td className="font-mono text-xs">{n.addr}</td>
                <td><Badge tone={n.ok ? "ok" : n.index === null ? "neutral" : "danger"}>{n.ok ? "answering" : n.error || "not answering"}</Badge></td>
                <td>{"version" in n ? n.version : "-"}</td>
                <td>{"running" in n && n.running !== undefined ? `${n.running} / ${n.max_running}` : "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardBody>
    </Card>
  );
}

type Probe = { state: "idle" | "busy" | "ok" | "failed"; text: string };

/** Provider reachability, one connection test per profile, only when asked. */
function Providers({ canManage }: { canManage: boolean }) {
  const profiles = useQuery({
    queryKey: ["pilot", "profiles"],
    queryFn: () => api.get<{ profiles: { name: string; provider: string; model: string }[] }>("/api/profiles"),
  });
  const [probes, setProbes] = useState<Record<string, Probe>>({});
  const names = ["default", ...(profiles.data?.profiles.map((p) => p.name) ?? [])];
  async function test(name: string) {
    setProbes((p) => ({ ...p, [name]: { state: "busy", text: "Testing…" } }));
    try {
      const r = await api.post<{ provider: string; model: string; latency_ms: number }>("/api/settings/test", name === "default" ? {} : { profile: name });
      setProbes((p) => ({ ...p, [name]: { state: "ok", text: `${r.provider} / ${r.model} · ${r.latency_ms} ms` } }));
    } catch (e) {
      const status = e instanceof ApiError ? `HTTP ${e.status}: ` : "";
      setProbes((p) => ({ ...p, [name]: { state: "failed", text: status + (e instanceof Error ? e.message : String(e)) } }));
    }
  }
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Model providers</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            A connection test sends one short request to the provider of each profile; it runs only when you ask.
            {!canManage && " Testing needs pilot.manage."}
          </p>
        </div>
      </CardHeader>
      <CardBody className="p-0">
        <table className="virca-table">
          <thead><tr><th>Profile</th><th>Provider / model</th><th>Result</th><th /></tr></thead>
          <tbody>
            {names.map((name) => {
              const p = profiles.data?.profiles.find((x) => x.name === name);
              const probe = probes[name] ?? { state: "idle", text: "" };
              return (
                <tr key={name}>
                  <td>{name === "default" ? "default (shared)" : name}</td>
                  <td>{p ? `${p.provider} / ${p.model}` : name === "default" ? "AI settings" : "-"}</td>
                  <td>
                    {probe.state === "ok" && <Badge tone="ok">{probe.text}</Badge>}
                    {probe.state === "failed" && <span className="text-xs text-[var(--major-ink)] [overflow-wrap:anywhere]">{probe.text}</span>}
                    {probe.state === "busy" && <span role="status" className="text-xs">{probe.text}</span>}
                  </td>
                  <td className="text-right">
                    {canManage && (
                      <Button size="sm" disabled={probe.state === "busy"} onClick={() => void test(name)} aria-label={`Test ${name}`}>
                        Test
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </CardBody>
    </Card>
  );
}

/** Health: the console's first screen. */
export function HealthPage({ canManage }: { canManage: boolean }) {
  const q = useQuery({ queryKey: ["pilot", "health"], queryFn: () => api.get<Health>("/api/health"), refetchInterval: 30_000 });
  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!q.data) return <Skeleton className="h-64 w-full" />;
  const h = q.data;
  const vs = h.vserv.health;
  const cert = h.cert;
  return (
    <div className="virca-sections">
      {cert.state === "expired" && <ErrorNotice>The pilot API certificate expired {when(cert.not_after_ms)}: VSERV cannot reach this VPILOT once it reconnects. Replace keys/pilot-grpc.* (or tls.cert/tls.key) and restart.</ErrorNotice>}
      {cert.state === "expiring" && <ErrorNotice>The pilot API certificate expires in {cert.days_left} days ({when(cert.not_after_ms)}).</ErrorNotice>}
      {vs.checked && vs.ok === false && <ErrorNotice>VSERV does not answer at {h.vserv.mcp_url.replace(/\/mcp$/, "/api/health")}: {vs.error}. AI runs cannot reach VSERV's tools.</ErrorNotice>}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>This VPILOT</CardTitle></CardHeader>
          <CardBody>
            <dl className="m-0">
              <Row label="Version">{h.version}</Row>
              <Row label="Build">{h.build}</Row>
              <Row label="Up since">{when(h.started_ms)} ({elapsed(h.uptime_ms)})</Row>
              <Row label="Pilot API">{h.listen || "-"}</Row>
              <Row label="Runs">{h.running} / {h.max_running}</Row>
              <Row label="Data folder">{h.data_dir}</Row>
              <Row label="pilot.db">{mb(h.db_bytes)}</Row>
            </dl>
          </CardBody>
        </Card>
        <Card>
          <CardHeader><CardTitle>Connections</CardTitle></CardHeader>
          <CardBody>
            <dl className="m-0">
              <Row label="VSERV MCP">{h.vserv.mcp_url || "-"}</Row>
              <Row label="VSERV answers">
                {!vs.checked ? "not checked" : vs.ok ? <Badge tone="ok">yes · {vs.latency_ms} ms</Badge> : <Badge tone="danger">no</Badge>}
              </Row>
              <Row label="Last MCP answer">{h.vserv.last_contact.ok_ms ? when(h.vserv.last_contact.ok_ms) : "none since start"}</Row>
              {h.vserv.last_contact.error_ms > 0 && (
                <Row label="Last MCP failure">{when(h.vserv.last_contact.error_ms)}: {h.vserv.last_contact.error}</Row>
              )}
              <Row label="Certificate"><Badge tone={CERT_TONE[cert.state]}>{cert.state}</Badge> {cert.subject}</Row>
              <Row label="Expires">{cert.not_after_ms ? `${when(cert.not_after_ms)} (${cert.days_left} days)` : "-"}</Row>
              <Row label="Fingerprint"><span className="font-mono">{cert.fingerprint || "-"}</span></Row>
            </dl>
          </CardBody>
        </Card>
      </div>
      <Nodes />
      <Providers canManage={canManage} />
    </div>
  );
}
