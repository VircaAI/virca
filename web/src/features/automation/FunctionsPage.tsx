// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search, Trash2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Input, Select } from "../../components/ui/Input";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import {
  DeleteFunctionDialog,
  FunctionDetailPage,
  UndeployFunctionDialog,
  type FunctionFileRecord,
} from "./FunctionDetailPage";

interface FunctionsListResponse {
  files: FunctionFileRecord[];
}

export function FunctionsPage({ me, route }: RoutePageProps) {
  const qc = useQueryClient();
  const [osFilter, setOsFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [undeployTarget, setUndeployTarget] = useState<{ os: string; name: string; group: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ os: string; name: string } | null>(null);

  const canWrite = me.permissions.includes("function.write");
  const canUndeploy = me.permissions.includes("function.undeploy");
  const canDelete = me.permissions.includes("function.delete");

  const listQuery = useQuery({
    queryKey: ["functions"],
    queryFn: () => api.get<FunctionsListResponse>("/api/functions"),
    enabled: route.segments.length === 0,
  });

  const filtered = useMemo(() => {
    const files = listQuery.data?.files ?? [];
    const q = search.trim().toLowerCase();
    return files.filter((f) => {
      if (osFilter !== "all" && f.os !== osFilter) return false;
      if (!q) return true;
      const fnNames = (f.functions || []).map((x) => x.name).join(" ").toLowerCase();
      const groups = (f.deployed || []).map((d) => d.action_group).join(" ").toLowerCase();
      return (
        f.name.toLowerCase().includes(q) ||
        f.os.toLowerCase().includes(q) ||
        f.created_by.toLowerCase().includes(q) ||
        fnNames.includes(q) ||
        groups.includes(q)
      );
    });
  }, [listQuery.data, osFilter, search]);

  // Sub-routes: #functions/new, #functions/:os/:name, #functions/:os/:name/:ver
  if (route.segments[0] === "new") {
    return <FunctionDetailPage me={me} mode="new" />;
  }
  if (route.segments.length >= 2) {
    const [os, name, verStr] = route.segments;
    const version = verStr ? Number(verStr) : undefined;
    return (
      <FunctionDetailPage
        me={me}
        mode="detail"
        os={os}
        name={name}
        version={Number.isFinite(version) ? version : undefined}
      />
    );
  }

  if (listQuery.isLoading) {
    return (
      <PageLayout archetype="fluid" className="space-y-4">
        <Skeleton className="h-14 w-full rounded-xl" />
        <Skeleton className="h-64 w-full rounded-xl" />
      </PageLayout>
    );
  }

  if (listQuery.isError) {
    return (
      <PageLayout archetype="fluid">
        <EmptyState
          title="Could not load host functions"
          description={listQuery.error instanceof Error ? listQuery.error.message : "Unknown error"}
          action={<Button onClick={() => void listQuery.refetch()}>Retry</Button>}
        />
      </PageLayout>
    );
  }

  const totalFiles = listQuery.data?.files.length ?? 0;

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid="functions-page">
      <Card>
        <CardHeader className="flex-wrap">
          <div>
            <CardTitle>Host Functions</CardTitle>
            <p className="text-xs text-[var(--text-muted)] m-0 mt-0.5">
              YAML command definitions deployed to Action Groups and imported by Host Books. Draft → review → approved →
              deployed.
            </p>
          </div>
          {canWrite && (
            <Button variant="primary" size="sm" onClick={() => navigate("#functions/new")}>
              <Plus className="h-3.5 w-3.5" />
              New function file
            </Button>
          )}
        </CardHeader>

        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search file, function, group, or author..."
                aria-label="Search host functions"
                className="pl-8"
              />
            </div>
            <div className="w-36">
              <Select value={osFilter} onChange={(e) => setOsFilter(e.target.value)} aria-label="Filter by OS">
                <option value="all">All OS</option>
                <option value="linux">linux</option>
                <option value="darwin">darwin</option>
                <option value="windows">windows</option>
              </Select>
            </div>
            <span className="text-xs text-[var(--text-muted)] ml-auto">
              {filtered.length} of {totalFiles} file{totalFiles === 1 ? "" : "s"}
            </span>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              title={totalFiles === 0 ? "No function files yet" : "No matching function files"}
              description={
                totalFiles === 0
                  ? "Create a YAML function file here, install one from the library, or ask an AI tool over MCP."
                  : "Adjust your OS filter or search query."
              }
              action={
                totalFiles === 0 && canWrite ? (
                  <Button variant="primary" size="sm" onClick={() => navigate("#functions/new")}>
                    New function file
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>File</th>
                    <th>OS</th>
                    <th>Latest</th>
                    <th>State</th>
                    <th>Severity</th>
                    <th>Functions</th>
                    <th>Deployed to</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => {
                    const deployed = f.deployed ?? [];
                    const fnCount = Array.isArray(f.functions) ? f.functions.length : 0;
                    return (
                      <tr key={`${f.os}/${f.name}`} className="hover:bg-[var(--bg-subtle)]/60">
                        <td>
                          <a
                            href={`#functions/${encodeURIComponent(f.os)}/${encodeURIComponent(f.name)}`}
                            onClick={(e) => {
                              e.preventDefault();
                              navigate(`#functions/${encodeURIComponent(f.os)}/${encodeURIComponent(f.name)}`);
                            }}
                            className="font-mono font-semibold text-[var(--accent)] hover:underline"
                          >
                            {f.name}
                          </a>
                        </td>
                        <td>
                          <Badge tone="neutral">{f.os}</Badge>
                        </td>
                        <td className="font-mono">v{f.version}</td>
                        <td>
                          <StatePill state={f.state} />
                        </td>
                        <td>
                          <SeverityPill severity={f.severity} />
                        </td>
                        <td>{fnCount}</td>
                        <td>
                          {deployed.length === 0 ? (
                            <span className="text-xs text-[var(--text-muted)]">—</span>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {deployed.map((d) => (
                                <Badge key={d.action_group} tone="accent" className="pr-1">
                                  <span>
                                    {d.action_group} v{d.version}
                                  </span>
                                  {canUndeploy && (
                                    <button
                                      type="button"
                                      title={`Undeploy from ${d.action_group}`}
                                      aria-label={`Undeploy ${f.name} from ${d.action_group}`}
                                      onClick={() =>
                                        setUndeployTarget({ os: f.os, name: f.name, group: d.action_group })
                                      }
                                      className="ml-0.5 rounded-full p-0.5 hover:bg-[var(--danger-soft)] hover:text-[var(--danger)] cursor-pointer"
                                    >
                                      <X className="h-3 w-3" />
                                    </button>
                                  )}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                          <div className="flex items-center justify-between gap-2">
                            <span>
                              {ago(f.created_ms)} · {f.created_by}
                            </span>
                            {deployed.length === 0 && canDelete && (
                              <button
                                type="button"
                                title="Delete from VSERV"
                                aria-label={`Delete ${f.os}/${f.name}`}
                                onClick={() => setDeleteTarget({ os: f.os, name: f.name })}
                                className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger)] cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      <UndeployFunctionDialog
        target={undeployTarget}
        onClose={() => setUndeployTarget(null)}
        onCompleted={() => void qc.invalidateQueries({ queryKey: ["functions"] })}
      />

      <DeleteFunctionDialog
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onDeleted={() => void qc.invalidateQueries({ queryKey: ["functions"] })}
      />
    </PageLayout>
  );
}
