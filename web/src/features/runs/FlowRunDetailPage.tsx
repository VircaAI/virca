// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { StatePill } from "../../components/ui/Badge";
import { Card, CardBody, CardTitle, EmptyState } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { when } from "../../lib/format";
import { DurableBadge } from "../automation/DurableBadge";
import type { LogLine } from "../action-logs/LogKind";
import { CallDiagram } from "./CallDiagram";
import { CancelRun, RunError, StructuredReportView, type ExecutionRecord } from "./ExecDetailPage";
import { FlowVariables } from "./FlowVariables";
import { RunLogPage } from "./RunLogPage";
import { RunsTable } from "./RunSignals";
import { RunSource, sourceHref, VersionLink } from "./RunSource";

/** The books a flow run ran or may run: pinned versions (approved runs), else the versions that ran. */
function FlowBooks({ pins, books }: { pins: unknown; books: ExecutionRecord[] }) {
  const pinned: Record<string, number> =
    pins && typeof pins === "object" ? Object.fromEntries(Object.entries(pins as Record<string, unknown>).filter(([, v]) => typeof v === "number")) as Record<string, number> : {};
  const seen = new Map<string, { version: number; runs: ExecutionRecord[] }>();
  for (const [n, v] of Object.entries(pinned)) seen.set(n, { version: v, runs: [] });
  for (const b of books) {
    const e = seen.get(b.book) ?? { version: b.version, runs: [] };
    e.runs.push(b);
    seen.set(b.book, e);
  }
  if (seen.size === 0) return null;
  return (
    <div className="text-xs" data-testid="flow-books">
      <div className="font-semibold">Books it ran</div>
      <ul className="m-0 pl-4">
        {[...seen.entries()].map(([n, e]) => (
          <li key={n}>
            <VersionLink kind="book" name={n} version={e.version} />
            {pinned[n] ? " (pinned)" : ""} · <a className="text-[var(--accent)] hover:underline" href={sourceHref("book", n, e.version)}>source</a>
            {e.runs.map((r) => (
              <span key={r.br_exid}> · <a className="text-[var(--accent)] hover:underline" href={`#runs/exec/${encodeURIComponent(r.br_exid)}`}>run on {r.hostname || r.br_exid.slice(0, 8)}</a></span>
            ))}
          </li>
        ))}
      </ul>
    </div>
  );
}

export interface FlowRunRecord {
  fw_exid: string;
  name: string;
  version: number;
  status: string;
  params: Record<string, unknown>;
  requester: string;
  created_ms: number;
  ended_ms: number;
  error: string;
  result: unknown;
  summary: string;
  durable: boolean;
  sha256: string;
  pins: unknown;
  resumed_ms: number;
}
interface FlowRunDetailResponse {
  run: FlowRunRecord;
  reports: { step: string; data: unknown }[];
  books: ExecutionRecord[];
  log: LogLine[];
  log_total: number;
  log_shown_max: number;
}
export function FlowRunDetailPage({ me, fw_exid }: { me: MeResponse; fw_exid: string }) {
  const base = "/api/flow-runs/" + encodeURIComponent(fw_exid);
  const allowed = me.permissions.includes("view");
  const { data, error } = useQuery({
    queryKey: ["runs", base],
    queryFn: () => api.get<FlowRunDetailResponse>(base),
    enabled: allowed,
    refetchInterval: (q) => (q.state.data?.run.status === "running" ? 1500 : false),
  });
  if (!allowed) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  const run = data?.run;
  const active = run?.status === "running";
  const books = data?.books ?? [];
  return (
    <PageLayout archetype="fluid">
      <Card>
        <CardBody className="space-y-3 text-sm">
          <a href="#runs" className="inline-block text-xs text-[var(--accent)]">
            All runs
          </a>
          <RunError error={error} />
          {!run ? (
            !error && "Loading…"
          ) : (
            <>
              <div className="flex items-center gap-2 flex-wrap">
                <CardTitle><VersionLink kind="flow" name={run.name} version={run.version} className="hover:underline" /></CardTitle> <StatePill state={run.status} />
                {run.durable && <DurableBadge />} · by {run.requester} · {when(run.created_ms)}
              </div>
              {!!run.resumed_ms && (
                <div className="rounded-md p-2 bg-[var(--info-soft)] text-[var(--info)]">
                  resumed after restart {when(run.resumed_ms)}
                </div>
              )}
              <FieldError message={run.error} />
              <RunSource kind="flow" name={run.name} version={run.version} />
              <FlowBooks pins={run.pins} books={books} />
              {active && me.permissions.includes("run.execute") && <CancelRun flow base={base} />}
              <div className="border-t divide-y border-[var(--line-default)] divide-[var(--line-default)]">
                {!!data?.reports?.length && (
                  <section className="space-y-2 py-3">
                    <h3 className="section-title">Report</h3>
                    {data.reports.map((report, i) => (
                      <StructuredReportView key={i} {...report} />
                    ))}
                  </section>
                )}
                {run.summary && (
                  <section className="space-y-2 py-3">
                    <h3 className="section-title">Summary</h3>
                    <pre className="whitespace-pre-wrap text-xs">{run.summary}</pre>
                  </section>
                )}
                <section className="space-y-2 py-3">
                  <h3 className="section-title">Call diagram</h3>
                  <CallDiagram run={run} books={books} log={data?.log ?? []} />
                </section>
                <section className="space-y-2 py-3">
                  <h3 className="section-title">Host book runs</h3>
                  <RunsTable rows={books} />
                </section>
                {run.durable && <FlowVariables key={base + "/vars"} base={base} active={active} />}
                <RunLogPage key={base} base={base} active={active} />
              </div>
            </>
          )}
        </CardBody>
      </Card>
    </PageLayout>
  );
}
