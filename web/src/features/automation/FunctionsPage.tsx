// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Rocket, Search, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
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
import { DeployStatus, GroupChip, statusText, type GroupStatus } from "./FunctionGroups";
import { GroupBulkActions } from "./GroupBulkActions";
import { GroupSync } from "./GroupSync";

interface FunctionsListResponse {
  files: (FunctionFileRecord & { groups?: GroupStatus[] })[];
}

/** The action group chosen at the top (#functions?group=x); "" is all groups. */
function groupFromHash(): string {
  return new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("group") ?? "";
}

export function FunctionsPage({ me, route }: RoutePageProps) {
  const qc = useQueryClient();
  const [osFilter, setOsFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [undeployTarget, setUndeployTarget] = useState<{ os: string; name: string; group: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ os: string; name: string } | null>(null);
  const [group, setGroupState] = useState(groupFromHash);
  useEffect(() => {
    const on = () => {
      if (window.location.hash.startsWith("#functions") && !window.location.hash.startsWith("#functions/")) setGroupState(groupFromHash());
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  // Selected files in the one-group view, by name; cleared when the group changes.
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const setGroup = (g: string) => {
    setPicked(new Set());
    setGroupState(g);
    window.history.replaceState(null, "", g ? `#functions?group=${encodeURIComponent(g)}` : "#functions");
  };
  const groupsQuery = useQuery({
    queryKey: ["groups"],
    queryFn: () => api.get<{ groups: { name: string; os: string }[] }>("/api/groups"),
    enabled: route.segments.length === 0,
  });
  const groupList = groupsQuery.data?.groups ?? [];
  const selected = groupList.find((g) => g.name === group);
  const canRequestDeploy = me.permissions.includes("deploy.request");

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
      // A group is OS + business area: choosing one fixes the OS; the OS filter is for All groups.
      if (selected ? f.os !== selected.os : osFilter !== "all" && f.os !== osFilter) return false;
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
  }, [listQuery.data, osFilter, search, selected]);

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
              YAML command definitions deployed to Action Groups and imported by Host Books. The file state is about its content
              (draft → review → approved); each action group deploys, waits for or refuses a version on its own.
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
            <div className="w-48">
              <Select value={group} onChange={(e) => setGroup(e.target.value)} aria-label="Action group">
                <option value="">All groups</option>
                {groupList.filter((g) => osFilter === "all" || g.os === osFilter || g.name === group).map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name} ({g.os})
                  </option>
                ))}
              </Select>
            </div>
            {selected ? (
              <span data-testid="group-os"><Badge tone="neutral">{selected.os}</Badge></span>
            ) : (
            <div className="w-36">
              <Select value={osFilter} onChange={(e) => setOsFilter(e.target.value)} aria-label="Filter by OS">
                <option value="all">All OS</option>
                <option value="linux">linux</option>
                <option value="darwin">darwin</option>
                <option value="windows">windows</option>
              </Select>
            </div>
            )}
            <span className="text-xs text-[var(--text-muted)] ml-auto">
              {filtered.length} of {totalFiles} file{totalFiles === 1 ? "" : "s"}
            </span>
          </div>

          {selected && <GroupSync me={me} group={group} />}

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
            selected ? (
            <div className="space-y-2">
            {filtered.some((f) => picked.has(f.name)) && (
              <GroupBulkActions
                me={me}
                group={group}
                // Only visible rows: a search or filter keeps the selection scoped to what is shown.
                rows={filtered.filter((f) => picked.has(f.name)).map((f) => ({ name: f.name, os: f.os, version: f.version, state: f.state, g: (f.groups ?? []).find((x) => x.action_group === group) }))}
                onDone={() => setPicked(new Set())}
              />
            )}
            <div
              className="overflow-x-auto rounded-lg border border-[var(--border-default)]"
              data-testid="functions-group-view"
              role="region"
              aria-label={`Host functions in ${group}`}
              tabIndex={0}
            >
              <table className="virca-table">
                <thead>
                  <tr>
                    <th className="w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all visible files"
                        checked={filtered.length > 0 && filtered.every((f) => picked.has(f.name))}
                        onChange={(e) => setPicked(e.target.checked ? new Set(filtered.map((f) => f.name)) : new Set())}
                      />
                    </th>
                    <th>File</th>
                    <th>Latest</th>
                    <th>File state</th>
                    <th>Severity</th>
                    <th>Functions</th>
                    <th>Deploy</th>
                    <th>Last rejection</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => {
                    const g = (f.groups ?? []).find((x) => x.action_group === group);
                    const deployedV = g?.deployed?.version ?? 0;
                    const newer = f.state === "approved" && f.version > deployedV;
                    const href = `#functions/${encodeURIComponent(f.os)}/${encodeURIComponent(f.name)}`;
                    return (
                      <tr key={`${f.os}/${f.name}`}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select ${f.name}`}
                            checked={picked.has(f.name)}
                            onChange={(e) => {
                              const next = new Set(picked);
                              if (e.target.checked) next.add(f.name);
                              else next.delete(f.name);
                              setPicked(next);
                            }}
                          />
                        </td>
                        <td>
                          <a href={href} className="font-mono font-semibold text-[var(--accent)] hover:underline">
                            {f.name}
                          </a>
                        </td>
                        <td className="font-mono">v{f.version}</td>
                        <td>
                          <StatePill state={f.state} />
                        </td>
                        <td>
                          <SeverityPill severity={f.severity} />
                        </td>
                        <td>{Array.isArray(f.functions) ? f.functions.length : 0}</td>
                        <td className="text-xs">
                          {g ? <DeployStatus g={g} available={newer && deployedV > 0 ? f.version : undefined} /> : "not deployed"}
                        </td>
                        <td className="text-xs text-[var(--ink-3)]">{g?.rejected ? `v${g.rejected.version}: ${g.rejected.note} (${g.rejected.by}, ${ago(g.rejected.ms)})` : "—"}</td>
                        <td>
                          <div className="flex justify-end gap-1.5">
                            {canRequestDeploy && g?.status !== "pending" && (f.version > deployedV) && (
                              <Button size="sm" variant="secondary" onClick={() => navigate(`${href}?deploy=${encodeURIComponent(group)}`)}>
                                <Rocket className="h-3.5 w-3.5" />
                                Request deploy
                              </Button>
                            )}
                            {canUndeploy && g?.deployed && (
                              <Button size="sm" variant="ghost" aria-label={`Undeploy ${f.name} from ${group}`} onClick={() => setUndeployTarget({ os: f.os, name: f.name, group })}>
                                <X className="h-3.5 w-3.5" />
                                Undeploy
                              </Button>
                            )}
                            {g?.pending && (
                              <a className="text-xs text-[var(--accent)] hover:underline self-center" href={`#requests/deploy/${encodeURIComponent(g.pending.id)}`}>
                                {statusText(g)}
                              </a>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            </div>
            ) : (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>File</th>
                    <th>OS</th>
                    <th>Latest</th>
                    <th>File state</th>
                    <th>Severity</th>
                    <th>Functions</th>
                    <th>Groups</th>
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
                          {(f.groups ?? []).length === 0 ? (
                            <span className="text-xs text-[var(--text-muted)]">no {f.os} group</span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {(f.groups ?? []).map((g) => (
                                <GroupChip key={g.action_group} g={g} />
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
            )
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
