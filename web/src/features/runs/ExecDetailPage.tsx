// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, useMemo } from "react";
import { api, ApiError } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { Badge, StatePill, SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardTitle, EmptyState } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { when } from "../../lib/format";
import { RunLogPage } from "./RunLogPage";
import { isActiveRunStatus, RunSignals, type Alive } from "./RunSignals";
import { RunSource, VersionLink } from "./RunSource";

export interface ExecutionRecord {
  br_exid: string;
  book: string;
  version: number;
  host_id: string;
  hostname: string;
  fw_exid: string;
  status: string;
  severity: string;
  params: Record<string, unknown>;
  requester: string;
  created_ms: number;
  started_ms: number;
  ended_ms: number;
  err_code: string;
  err_msg: string;
  result: unknown;
  handoff_from?: string;
}

export interface ExecEventRecord {
  br_exid?: string;
  seq?: number;
  time_ms?: number;
  step?: string;
  kind: string;
  level?: string;
  text?: string;
  data?: unknown;
}

export interface ExecutionDetailResponse {
  execution: ExecutionRecord;
  alive?: Alive;
  events: ExecEventRecord[];
  log_total?: number;
  log_shown_max?: number;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function formatCellValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

export function StructuredReportView({ step, data }: { step?: string; data: unknown }) {
  const isRowArray = Array.isArray(data) && data.length > 0 && data.every(isPlainObject);
  const isKvObject = isPlainObject(data) && Object.keys(data).length > 0;
  const canTable = isRowArray || isKvObject;
  const [mode, setMode] = useState<"table" | "json">("json");

  const columns = useMemo(() => {
    if (!isRowArray) return [];
    const seen = new Set<string>();
    for (const row of data) {
      for (const k of Object.keys(row)) seen.add(k);
    }
    return Array.from(seen);
  }, [data, isRowArray]);

  return (
    <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-[var(--border-default)] px-3 py-2">
        <span className="text-xs font-medium text-[var(--text-secondary)] font-mono">{step || "report"}</span>
        {canTable && (
          <div className="inline-flex items-center gap-1">
            <Button size="sm" variant={mode === "table" ? "primary" : "ghost"} onClick={() => setMode("table")}>
              Table
            </Button>
            <Button size="sm" variant={mode === "json" ? "primary" : "ghost"} onClick={() => setMode("json")}>
              JSON
            </Button>
          </div>
        )}
      </div>

      {typeof data === "string" ? (
        <pre className="m-0 p-3 text-xs font-mono whitespace-pre-wrap overflow-x-auto text-[var(--text-primary)]">
          {data}
        </pre>
      ) : mode === "table" && isRowArray ? (
        <div className="overflow-x-auto">
          <table className="virca-table">
            <thead>
              <tr>
                {columns.map((col) => (
                  <th key={col}>{col}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.map((row, idx) => (
                <tr key={idx}>
                  {columns.map((col) => (
                    <td key={col} className="font-mono">
                      {formatCellValue(row[col])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : mode === "table" && isKvObject ? (
        <div className="overflow-x-auto">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Field</th>
                <th>Value</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data).map(([k, v]) => (
                <tr key={k}>
                  <td className="font-mono text-xs font-medium text-[var(--text-secondary)]">{k}</td>
                  <td className="font-mono whitespace-pre-wrap">{formatCellValue(v)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <pre className="m-0 p-3 text-xs font-mono whitespace-pre-wrap overflow-x-auto text-[var(--text-primary)]">
          {JSON.stringify(data, null, 2)}
        </pre>
      )}
    </div>
  );
}

export function RunError({ error }: { error: Error | null }) {
  return <FieldError message={error instanceof ApiError && error.status === 404 ? "no such run" : error?.message} />;
}

export function CancelRun({ base, flow = false }: { base: string; flow?: boolean }) {
  const client = useQueryClient();
  const cancel = useMutation({
    mutationFn: () => api.post<{ canceled: boolean }>(base + "/cancel"),
    onSuccess: () => client.invalidateQueries({ queryKey: ["runs"] }),
  });
  return (
    <div>
      <Button variant="danger" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
        {flow ? "Cancel run" : "Cancel"}
      </Button>
      <FieldError message={cancel.error?.message} />
    </div>
  );
}

export function ExecDetailPage({ me, br_exid }: { me: MeResponse; br_exid: string }) {
  const base = "/api/executions/" + encodeURIComponent(br_exid);
  const allowed = me.permissions.includes("view");
  const { data, error } = useQuery({
    queryKey: ["runs", base],
    queryFn: () => api.get<ExecutionDetailResponse>(base),
    enabled: allowed,
    refetchInterval: (q) => (isActiveRunStatus(q.state.data?.execution.status) ? 1500 : false),
  });
  if (!allowed) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  const run = data?.execution;
  const active = isActiveRunStatus(run?.status);
  const reports = data?.events.filter((e) => e.kind === "report") ?? [];
  return (
    <PageLayout archetype="fluid">
      <Card>
        <CardBody className="virca-sections text-sm">
          <a href="#runs" className="text-[var(--accent)]">
            All runs
          </a>
          <RunError error={error} />
          {!run ? (
            !error && "Loading…"
          ) : (
            <>
              <div className="flex flex-wrap gap-2 items-center">
                <CardTitle><VersionLink kind="book" name={run.book} version={run.version} className="hover:underline" /></CardTitle> on {run.hostname}
                <StatePill state={run.status} />
                <SeverityPill severity={run.severity} /> · by {run.requester} · {when(run.created_ms)}
                {run.fw_exid && (
                  <a className="text-[var(--accent)]" href={`#runs/flow/${encodeURIComponent(run.fw_exid)}`}>
                    ActionFlow run
                  </a>
                )}
                {active && <Badge tone="info">Live</Badge>}
              </div>
              <RunSignals run={run} alive={data?.alive} detail />
              <RunSource kind="book" name={run.book} version={run.version} />
              {active && me.permissions.includes("run.execute") && <CancelRun base={base} />}
              <CardTitle>Report</CardTitle>
              {reports.length ? (
                reports.map((r, i) => <StructuredReportView key={r.seq ?? i} step={r.step} data={r.data} />)
              ) : (
                <p className="text-[var(--ink-2)]">{active ? "Waiting for report…" : "This run reported nothing."}</p>
              )}
              {!!Object.keys(run.params ?? {}).length && (
                <>
                  <CardTitle>Params</CardTitle>
                  <pre className="text-xs overflow-auto">{JSON.stringify(run.params, null, 2)}</pre>
                </>
              )}
              <RunLogPage key={base} base={base} active={active} />
            </>
          )}
        </CardBody>
      </Card>
    </PageLayout>
  );
}
