// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Input, Select } from "../../components/ui/Input";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { ConcurrencyBadge, DurableBadge } from "./DurableBadge";
import { REVIEW_STATES, ReviewStateCell } from "./ReviewState";
import type { RoutePageProps } from "../../router/routes";
import {
  DeleteScriptDialog,
  SCRIPT_META,
  ScriptDetailPage,
  type ScriptKind,
  type ScriptRecord,
} from "./ScriptDetailPage";

interface ScriptsListResponse {
  items: ScriptRecord[];
}

export function ScriptsPage({ me, route, kind }: RoutePageProps & { kind: ScriptKind }) {
  const qc = useQueryClient();
  const meta = SCRIPT_META[kind];
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [deleteName, setDeleteName] = useState<string | null>(null);

  const canWrite = me.permissions.includes("book.write");
  const canDelete = me.permissions.includes("book.delete");

  const listQuery = useQuery({
    queryKey: ["scripts", kind],
    queryFn: () => api.get<ScriptsListResponse>(`/api/scripts/${kind}`),
    enabled: route.segments.length === 0,
  });

  const filtered = useMemo(() => {
    const items = listQuery.data?.items ?? [];
    const q = search.trim().toLowerCase();
    return items.filter((b) => {
      if (statusFilter === "valid" && !b.valid) return false;
      if (statusFilter === "invalid" && b.valid) return false;
      if (["reviewed", "needs_review", "passed_on", "rejected"].includes(statusFilter)) {
        if (!b.valid || (b.review_state?.state ?? (b.reviewed ? "reviewed" : "needs_review")) !== statusFilter) return false;
      }
      if (!q) return true;
      return (
        b.name.toLowerCase().includes(q) ||
        (b.title || "").toLowerCase().includes(q) ||
        (b.description || "").toLowerCase().includes(q) ||
        b.created_by.toLowerCase().includes(q)
      );
    });
  }, [listQuery.data, search, statusFilter]);

  // Sub-routes: #books/new, #books/:name, #books/:name/:ver (and #flows/...)
  if (route.segments[0] === "new") {
    return <ScriptDetailPage me={me} kind={kind} mode="new" />;
  }
  if (route.segments.length >= 1) {
    const [name, verStr] = route.segments;
    const version = verStr ? Number(verStr) : undefined;
    return (
      <ScriptDetailPage
        me={me}
        kind={kind}
        mode="detail"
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
          title={`Could not load ${meta.title.toLowerCase()}`}
          description={listQuery.error instanceof Error ? listQuery.error.message : "Unknown error"}
          action={<Button onClick={() => void listQuery.refetch()}>Retry</Button>}
        />
      </PageLayout>
    );
  }

  const totalItems = listQuery.data?.items.length ?? 0;

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid={`scripts-page-${kind}`}>
      <Card>
        <CardHeader className="flex-wrap">
          <div>
            <CardTitle>{meta.title}</CardTitle>
            {kind === "book" && (
              <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)]" data-testid="books-review-hint">
                No review needed: each run needs approval by its severity. Flows act on many hosts, so a flow version is reviewed before it can run.
              </p>
            )}
            <p className="text-xs text-[var(--text-muted)] m-0 mt-0.5">{meta.subtitle}</p>
          </div>
          <a className="ml-auto text-xs text-[var(--accent)]" href="#roles">
            Role levels
          </a>
          {canWrite && (
            <Button variant="primary" size="sm" onClick={() => navigate(`#${meta.view}/new`)}>
              <Plus className="h-3.5 w-3.5" />
              New {meta.one}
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
                placeholder={`Search ${meta.title.toLowerCase()}...`}
                aria-label={`Search ${meta.title}`}
                className="pl-8"
              />
            </div>
            <div className="w-40">
              <Select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by status"
              >
                <option value="all">All statuses</option>
                {kind === "flow" ? (
                  <>
                    {REVIEW_STATES.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
                  </>
                ) : (
                  <option value="valid">Valid</option>
                )}
                <option value="invalid">Invalid</option>
              </Select>
            </div>
            <span className="text-xs text-[var(--text-muted)] ml-auto">
              {filtered.length} of {totalItems}
            </span>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              title={totalItems === 0 ? `No ${meta.title.toLowerCase()} yet` : `No matching ${meta.title.toLowerCase()}`}
              description={
                totalItems === 0
                  ? `Create your first ${meta.one} using the starter template and approved functions.`
                  : "Adjust your search query or status filter."
              }
              action={
                totalItems === 0 && canWrite ? (
                  <Button variant="primary" size="sm" onClick={() => navigate(`#${meta.view}/new`)}>
                    New {meta.one}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Title</th>
                    <th>Version</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((b) => (
                    <tr key={b.name} className="hover:bg-[var(--bg-subtle)]/60">
                      <td>
                        <a
                          href={`#${meta.view}/${encodeURIComponent(b.name)}`}
                          onClick={(e) => {
                            e.preventDefault();
                            navigate(`#${meta.view}/${encodeURIComponent(b.name)}`);
                          }}
                          className="font-mono font-semibold text-[var(--accent)] hover:underline"
                        >
                          {b.name}
                        </a>{" "}
                        {b.durable && <DurableBadge />}
                        {typeof b.concurrency === "number" && b.concurrency !== 5 && <ConcurrencyBadge n={b.concurrency} />}
                      </td>
                      <td className="text-[var(--text-primary)]">{b.title || "—"}</td>
                      <td className="font-mono">v{b.version}</td>
                      <td>
                        <SeverityPill severity={b.severity} />
                      </td>
                      <td>
                        {!b.valid ? (
                          <Badge tone="danger" className="cursor-help">
                            invalid
                          </Badge>
                        ) : kind === "flow" ? (
                          <ReviewStateCell r={b.review_state ?? (b.reviewed ? { state: "reviewed" } : null)} />
                        ) : (
                          <Badge tone="ok">valid</Badge>
                        )}
                      </td>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                        <div className="flex items-center justify-between gap-2">
                          <span>
                            {ago(b.created_ms)} · {b.created_by}
                          </span>
                          {canDelete && (
                            <button
                              type="button"
                              title={`Delete ${b.name}`}
                              aria-label={`Delete ${b.name}`}
                              onClick={() => setDeleteName(b.name)}
                              className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--danger-soft)] hover:text-[var(--danger)] cursor-pointer"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      <DeleteScriptDialog
        kind={kind}
        name={deleteName}
        onClose={() => setDeleteName(null)}
        onDeleted={() => void qc.invalidateQueries({ queryKey: ["scripts", kind] })}
      />
    </PageLayout>
  );
}

export function BooksPage(props: RoutePageProps) {
  return <ScriptsPage {...props} kind="book" />;
}

export function FlowsPage(props: RoutePageProps) {
  return <ScriptsPage {...props} kind="flow" />;
}
