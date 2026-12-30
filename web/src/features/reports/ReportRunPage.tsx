// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, Printer, RotateCcw, Square } from "lucide-react";
import { useState } from "react";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button, buttonClassName } from "../../components/ui/Button";
import { Card, CardBody, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { fmtDuration, when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { formatBytes, pageKeys, pagesApi, splitRunError, type PageRunDetail } from "./api";
import { ReportMarkdown } from "./ReportMarkdown";
import { RunPageDialog } from "./RunPageDialog";

function paramText(v: unknown): string {
  if (v === null || v === undefined) return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

export function ReportRunPage({ pgExid, canRun = true }: { pgExid: string; canRun?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [rerun, setRerun] = useState(false);
  const run = useQuery({
    queryKey: pageKeys.run(pgExid),
    queryFn: () => pagesApi.runDetail(pgExid),
    refetchInterval: (q) => (q.state.data?.status === "running" ? 1500 : false),
  });
  const r = run.data;
  const page = useQuery({
    queryKey: pageKeys.page(r?.name ?? ""),
    queryFn: () => pagesApi.get(r!.name),
    enabled: rerun && !!r?.name,
  });
  const cancel = useMutation({
    mutationFn: () => pagesApi.cancel(pgExid),
    onSuccess: () => {
      toast.push("Cancel requested.", "info");
      void qc.invalidateQueries({ queryKey: pageKeys.run(pgExid) });
      void qc.invalidateQueries({ queryKey: ["page-runs"] });
    },
    onError: (err) => toast.push(err instanceof Error ? err.message : "Cancel failed.", "error"),
  });

  if (run.isLoading) {
    return (
      <div className="space-y-4 max-w-5xl">
        <Skeleton className="h-16 w-full rounded-xl" />
        <Skeleton className="h-96 w-full rounded-xl" />
      </div>
    );
  }
  if (!r) {
    return (
      <EmptyState
        title="Report not found"
        description={run.error instanceof Error ? run.error.message : undefined}
        action={<Button onClick={() => navigate("#pages")}>Back to Reports</Button>}
      />
    );
  }

  const isRunning = r.status === "running";
  const params = Object.entries(r.params ?? {});
  return (
    <div className="space-y-4 max-w-5xl report-page">
      <Card className="report-no-print">
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="ghost" size="sm" onClick={() => navigate("#pages")}>
              <ArrowLeft className="h-4 w-4" />
              Reports
            </Button>
            <h2 className="m-0 text-[length:var(--fs-head)] font-semibold">{r.title || r.name}</h2>
            <StatePill state={r.status} />
            <div className="ml-auto flex flex-wrap gap-2">
              {isRunning && (
                <Button size="sm" variant="danger" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
                  <Square className="h-3.5 w-3.5" />
                  Cancel
                </Button>
              )}
              {!isRunning && r.doc && (
                <>
                  <a className={buttonClassName("secondary", "sm")} href={pagesApi.docUrl(r.pg_exid)} download={`${r.name}-${r.pg_exid}.md`}>
                    <Download className="h-3.5 w-3.5" />
                    Download .md
                  </a>
                  <Button size="sm" variant="secondary" onClick={() => window.print()}>
                    <Printer className="h-3.5 w-3.5" />
                    Print
                  </Button>
                </>
              )}
              {canRun && (
                <Button size="sm" variant="secondary" onClick={() => setRerun(true)} disabled={isRunning}>
                  <RotateCcw className="h-3.5 w-3.5" />
                  Run again
                </Button>
              )}
            </div>
          </div>
          <RunMeta r={r} />
          {params.length > 0 && (
            <div className="flex flex-wrap gap-1.5 text-xs">
              {params.map(([k, v]) => (
                <span key={k} className="rounded border border-[var(--line-default)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono">
                  {k}={paramText(v)}
                </span>
              ))}
            </div>
          )}
          {r.error && <RunError error={r.error} line={r.error_line} col={r.error_col} />}
        </CardBody>
      </Card>

      <Card className="report-paper">
        <CardBody>
          {r.doc_hidden ? (
            <div className="text-sm text-[var(--ink-2)]" data-testid="report-doc-hidden">
              This report shows incident data. Reading it needs the <strong className="font-mono">{r.doc_hidden}</strong> permission.
            </div>
          ) : isRunning && !r.doc ? (
            <div className="space-y-3">
              <div className="text-xs text-[var(--ink-2)]">Building the report…</div>
              <Skeleton className="h-6 w-1/2" />
              <Skeleton className="h-40 w-full" />
            </div>
          ) : r.doc ? (
            <ReportMarkdown markdown={r.doc} />
          ) : (
            <div className="text-xs text-[var(--ink-2)]">This run produced no document.</div>
          )}
        </CardBody>
      </Card>

      {(r.sources?.length ?? 0) > 0 && <DataUsed r={r} />}
      {(r.log?.length ?? 0) > 0 && (
        <Card className="report-no-print">
          <CardBody className="space-y-2">
            <h3 className="m-0 text-sm font-semibold">Log</h3>
            <pre className="m-0 max-h-64 overflow-auto rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre-wrap">
              {r.log!.join("\n")}
            </pre>
          </CardBody>
        </Card>
      )}

      {rerun && page.data && (
        <RunPageDialog page={page.data} previous={r.params} open onOpenChange={(open) => !open && setRerun(false)} />
      )}
      {rerun && page.error && <FieldError message={page.error.message} />}
    </div>
  );
}

function RunMeta({ r }: { r: PageRunDetail }) {
  const items: [string, string][] = [
    ["Template", `${r.name} v${r.version}`],
    ["Requested by", `${r.requester || "—"}${r.via ? ` · ${r.via}` : ""}`],
    ["Started", when(r.created_ms)],
    ["Took", r.status === "running" ? fmtDuration(r.created_ms) + " so far" : fmtDuration(r.created_ms, r.ended_ms)],
    ["Size", formatBytes(r.bytes)],
    ["Run ID", r.pg_exid],
  ];
  return (
    <dl className="grid grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-1 text-xs m-0">
      {items.map(([k, v]) => (
        <div key={k} className="flex gap-2 min-w-0">
          <dt className="text-[var(--ink-3)] shrink-0">{k}</dt>
          <dd className="m-0 truncate font-medium" title={v}>
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function RunError({ error, line, col }: { error: string; line?: number | null; col?: number | null }) {
  const e = splitRunError(error, line, col);
  return (
    <div className="rounded-lg border border-[var(--major-line)] bg-[var(--major-surface)] px-3 py-2 text-xs text-[var(--major-ink)] font-mono">
      {e.line !== undefined && (
        <span className="font-semibold">
          L{e.line}
          {e.col !== undefined ? `:${e.col}` : ""}{" "}
        </span>
      )}
      {e.message}
    </div>
  );
}

function DataUsed({ r }: { r: PageRunDetail }) {
  return (
    <Card className="report-no-print">
      <CardBody className="space-y-2">
        <h3 className="m-0 text-sm font-semibold">Data used</h3>
        <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Options</th>
                <th>Rows</th>
                <th>Time</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              {(r.sources ?? []).map((s, k) => (
                <tr key={k}>
                  <td className="font-mono">{s.source}</td>
                  <td className="font-mono break-all">
                    {s.opts === undefined || s.opts === null ? "—" : typeof s.opts === "string" ? s.opts : JSON.stringify(s.opts)}
                  </td>
                  <td>{s.rows ?? "—"}</td>
                  <td className="text-xs">{s.ms !== undefined ? `${s.ms} ms` : "—"}</td>
                  <td className="space-x-1">
                    {s.truncated && (
                      <span title="More rows matched than the source limit; the report used the first part.">
                        <Badge tone="warn">truncated</Badge>
                      </span>
                    )}
                    {s.error && (
                      <span title={s.error}>
                        <Badge tone="danger">error</Badge>
                      </span>
                    )}
                    {s.filtered && (
                      <span title="Some rows were hidden because the requester lacks the permission to see them.">
                        <Badge tone="info">filtered by permission</Badge>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </CardBody>
    </Card>
  );
}
