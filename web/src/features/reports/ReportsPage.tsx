// SPDX-License-Identifier: AGPL-3.0-only

import { skipToken, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, Plus } from "lucide-react";
import { useState, type MouseEvent } from "react";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, EmptyState } from "../../components/ui/Card";
import { FieldError, Select } from "../../components/ui/Input";
import { PageLayout } from "../../components/layout/PageLayout";
import { Tabs, TabContent } from "../../components/ui/Tabs";
import { ago, fmtDuration } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { pageKeys, pagesApi, type PageRecord } from "./api";
import { PageTemplatePage } from "./PageTemplatePage";
import { ReportRunPage } from "./ReportRunPage";
import { RunPageDialog } from "./RunPageDialog";

export function ReportsPage(props: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <ReportsRoute {...props} />
    </PageLayout>
  );
}

function ReportsRoute({ me, route }: RoutePageProps) {
  if (!me.permissions.includes("page.view")) return <EmptyState title="Access denied" />;
  const canRun = me.permissions.includes("page.run");
  // #pages/run/<pg_exid> is a report; #pages/<name> (or #pages/new) is a template.
  const [first, id] = route.segments;
  if (first === "run" && id) return <ReportRunPage key={id} pgExid={id} canRun={canRun} />;
  if (first) return <PageTemplatePage key={first} me={me} name={first} />;
  return <ReportList canWrite={me.permissions.includes("page.write")} canRun={canRun} />;
}

function go(e: MouseEvent, href: string) {
  e.preventDefault();
  navigate(href);
}

const tabKey = ["report-list-tab"];
const STATUSES = ["running", "completed", "failed", "canceled", "timeout"];

function ReportList({ canWrite, canRun }: { canWrite: boolean; canRun: boolean }) {
  const client = useQueryClient();
  // Keep the chosen tab when coming back from a report.
  const { data: tab = "runs" } = useQuery<string>({ queryKey: tabKey, queryFn: skipToken, gcTime: Infinity });
  const [status, setStatus] = useState("");
  const [running, setRunning] = useState<PageRecord | null>(null);

  const pages = useQuery({ queryKey: pageKeys.pages, queryFn: pagesApi.list });
  const runs = useQuery({
    queryKey: pageKeys.runs({ status }),
    queryFn: () => pagesApi.runs({ status, limit: 100 }),
    refetchInterval: (q) => (q.state.data?.some((r) => r.status === "running") ? 2000 : 15000),
  });

  return (
    <Card>
      <CardBody className="space-y-4">
        <Tabs
          value={tab}
          onValueChange={(v) => client.setQueryData(tabKey, v)}
          items={[
            { value: "runs", label: "Runs", badge: runs.data?.length },
            { value: "templates", label: "Templates", badge: pages.data?.length },
          ]}
        >
          <TabContent value="runs" className="space-y-3 mt-3">
            <div className="flex items-center gap-2">
              <div className="w-40">
                <Select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value)}>
                  <option value="">All statuses</option>
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </Select>
              </div>
              <span className="text-xs text-[var(--ink-2)]">Reports are visible to everyone with the view permission.</span>
            </div>
            <FieldError message={runs.error?.message} />
            {runs.isLoading && "Loading…"}
            {runs.data && runs.data.length === 0 && (
              <EmptyState title="No reports yet" description="Open Templates and run one." />
            )}
            {runs.data && runs.data.length > 0 && (
              <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                <table className="virca-table">
                  <thead>
                    <tr>
                      <th>Report</th>
                      <th>Status</th>
                      <th>By</th>
                      <th>Started</th>
                      <th>Took</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.data.map((r) => (
                      <tr key={r.pg_exid}>
                        <td>
                          <a
                            href={`#pages/run/${encodeURIComponent(r.pg_exid)}`}
                            onClick={(e) => go(e, `#pages/run/${encodeURIComponent(r.pg_exid)}`)}
                            className="font-semibold text-[var(--accent)] hover:underline"
                          >
                            {r.title || r.name}
                          </a>{" "}
                          <span className="font-mono text-xs text-[var(--ink-3)]">
                            {r.name} v{r.version}
                          </span>
                        </td>
                        <td>
                          <StatePill state={r.status} />
                        </td>
                        <td>
                          {r.requester || "—"}
                          {r.via && r.via !== "web" ? ` · ${r.via}` : ""}
                        </td>
                        <td className="text-xs whitespace-nowrap">{ago(r.created_ms)}</td>
                        <td className="text-xs whitespace-nowrap">
                          {r.status === "running" ? "…" : fmtDuration(r.created_ms, r.ended_ms)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </TabContent>

          <TabContent value="templates" className="space-y-3 mt-3">
            {canWrite && (
              <div className="flex justify-end">
                <Button variant="primary" size="sm" onClick={() => navigate("#pages/new")}>
                  <Plus className="h-3.5 w-3.5" />
                  New template
                </Button>
              </div>
            )}
            <FieldError message={pages.error?.message} />
            {pages.isLoading && "Loading…"}
            {pages.data && pages.data.length === 0 && <EmptyState title="No report templates" />}
            {pages.data && pages.data.length > 0 && (
              <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                <table className="virca-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Title</th>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Updated</th>
                      <th><span className="sr-only">Actions</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {pages.data.map((p) => (
                      <tr key={p.name}>
                        <td>
                          <a
                            href={`#pages/${encodeURIComponent(p.name)}`}
                            onClick={(e) => go(e, `#pages/${encodeURIComponent(p.name)}`)}
                            className="font-mono font-semibold text-[var(--accent)] hover:underline"
                          >
                            {p.name}
                          </a>{" "}
                          {p.official && <Badge tone="accent">official</Badge>}
                        </td>
                        <td>
                          <div>{p.title || "—"}</div>
                          {p.description && <div className="text-xs text-[var(--ink-3)]">{p.description.split("\n")[0]}</div>}
                        </td>
                        <td className="font-mono">v{p.version}</td>
                        <td>
                          {p.valid ? (
                            <Badge tone="ok">valid</Badge>
                          ) : (
                            <span title={p.last_error || undefined}>
                              <Badge tone="danger">invalid</Badge>
                            </span>
                          )}
                        </td>
                        <td className="text-xs whitespace-nowrap">{ago(p.updated_ms)}</td>
                        <td className="text-right">
                          {canRun && (
                            <Button size="sm" disabled={!p.valid} onClick={() => setRunning(p)}>
                              <Play className="h-3.5 w-3.5" />
                              Run
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </TabContent>
        </Tabs>
        {running && (
          <RunPageDialog page={running} open onOpenChange={(open) => !open && setRunning(null)} />
        )}
      </CardBody>
    </Card>
  );
}
