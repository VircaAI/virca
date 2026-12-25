// SPDX-License-Identifier: AGPL-3.0-only

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { RefreshCw, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Select } from "../../components/ui/Input";
import { PagerFooter } from "../../components/ui/PagerFooter";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { ChangeValue } from "../../components/audit/ChangeValue";
import { localInputToMs, msToLocalInput, PAGE_SIZES } from "../database/api";

export interface AuditEntry {
  id: number;
  at_ms: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
  /** Configuration changes: the value before (null/absent: did not exist) and after. */
  old_value?: string | null;
  new_value?: string | null;
  /** A secret: neither value is kept, it shows as changed. */
  secret?: boolean;
}

/** Old -> new of a configuration change, or nothing for other entries. */
export function ChangeCell({ e }: { e: AuditEntry }) {
  if (e.new_value === undefined || e.new_value === null) return null;
  return <ChangeValue old={e.old_value} value={e.new_value} secret={e.secret} testId={`change-${e.id}`} />;
}

/** A VSERV `pilot.setting` line links to that VPILOT console's Audit Log, where the change is. */
function DetailCell({ e }: { e: AuditEntry }) {
  const m = e.action === "pilot.setting" ? /pilot\/(\d+)\/#audit$/.exec(e.detail) : null;
  if (!m) return <>{e.detail}</>;
  return (
    <>
      {e.detail.replace(/ · pilot\/\d+\/#audit$/, "")} ·{" "}
      <a className="text-[var(--accent)] hover:underline" href={`pilot/${m[1] === "0" ? "" : `${m[1]}/`}#audit`} onClick={(ev) => ev.stopPropagation()}>
        VPILOT console Audit Log
      </a>
    </>
  );
}

export interface AuditPageResponse {
  items: AuditEntry[];
  total: number;
  offset: number;
  limit: number;
}

export const RANGES = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 } as const;
export type RangeKey = keyof typeof RANGES | "all" | "custom";

/** Audit page state, mirrored in the URL hash (#audit?…) so a view can be shared. */
export interface AuditState {
  range: RangeKey;
  /** Custom range bounds as datetime-local strings. */
  from: string;
  to: string;
  actor: string;
  action: string;
  target: string;
  q: string;
  /** One entry by id (a link from Settings history); 0: none. */
  id: number;
  page: number;
}

const PAGE_SIZE_KEY = "virca.audit.pageSize";

function loadPageSize(): number {
  try {
    const n = Number(window.localStorage.getItem(PAGE_SIZE_KEY));
    return (PAGE_SIZES as readonly number[]).includes(n) ? n : 50;
  } catch {
    return 50;
  }
}

function savePageSize(n: number): void {
  try {
    window.localStorage.setItem(PAGE_SIZE_KEY, String(n));
  } catch {
    // Storage may be unavailable (private window); the choice then lasts for this visit only.
  }
}

export function parseAuditState(hash: string): AuditState {
  const i = hash.indexOf("?");
  const p = new URLSearchParams(i >= 0 ? hash.slice(i + 1) : "");
  const range = p.get("range") ?? "all";
  const page = Number(p.get("page") ?? "1");
  return {
    range: (range in RANGES || range === "custom" ? range : "all") as RangeKey,
    from: p.get("from") ?? "",
    to: p.get("to") ?? "",
    actor: p.get("actor") ?? "",
    action: p.get("action") ?? "",
    target: p.get("target") ?? "",
    q: p.get("q") ?? "",
    id: Number(p.get("id") ?? "0") || 0,
    page: Number.isInteger(page) && page > 1 ? page - 1 : 0,
  };
}

/** The hash for a state; defaults are left out so the plain route stays "#audit". */
export function auditStateToHash(s: AuditState): string {
  const p = new URLSearchParams();
  if (s.range !== "all") p.set("range", s.range);
  if (s.range === "custom") {
    if (s.from) p.set("from", s.from);
    if (s.to) p.set("to", s.to);
  }
  for (const k of ["actor", "action", "target", "q"] as const) {
    if (s[k].trim()) p.set(k, s[k].trim());
  }
  if (s.id > 0) p.set("id", String(s.id));
  if (s.page > 0) p.set("page", String(s.page + 1));
  const qs = p.toString();
  return qs ? `audit?${qs}` : "audit";
}

/** The /api/audit query string for a state; relative ranges count back from `now`. */
export function buildAuditParams(s: AuditState, pageSize: number, now: number): string {
  const p = new URLSearchParams({ offset: String(s.page * pageSize), limit: String(pageSize) });
  if (s.range in RANGES) {
    p.set("from_ms", String(now - RANGES[s.range as keyof typeof RANGES]));
  } else if (s.range === "custom") {
    const from = s.from ? localInputToMs(s.from) : null;
    const to = s.to ? localInputToMs(s.to) : null;
    if (from) p.set("from_ms", String(from));
    if (to) p.set("to_ms", String(to));
  }
  for (const k of ["actor", "action", "target", "q"] as const) {
    if (s[k].trim()) p.set(k, s[k].trim());
  }
  if (s.id > 0) p.set("id", String(s.id));
  return p.toString();
}

/** Prefix groups ("ai.*") for actions sharing a first segment, followed by each action. */
export function actionOptions(actions: { action: string; count: number }[]): { value: string; label: string }[] {
  const groups = new Map<string, number>();
  for (const a of actions) {
    const dot = a.action.indexOf(".");
    if (dot > 0) {
      const g = a.action.slice(0, dot + 1);
      groups.set(g, (groups.get(g) ?? 0) + a.count);
    }
  }
  const out: { value: string; label: string }[] = [];
  for (const [g, n] of [...groups].sort(([a], [b]) => a.localeCompare(b))) {
    out.push({ value: `${g}*`, label: `${g}* (${n})` });
  }
  for (const a of actions) out.push({ value: a.action, label: `${a.action} (${a.count})` });
  return out;
}

function formatStamp(ms: number): string {
  return ms ? msToLocalInput(ms).replace("T", " ") : "—";
}

/** The audit log. The VPILOT console shows its own audit with the same page (`title`). */
export function AuditPage({ title = "Audit log" }: Partial<RoutePageProps> & { title?: string }) {
  const [state, setStateRaw] = useState<AuditState>(() => parseAuditState(window.location.hash));
  const [pageSize, setPageSize] = useState(loadPageSize);
  const [open, setOpen] = useState<AuditEntry | null>(null);
  // Relative ranges are anchored when the filters change, so the query key stays stable.
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const onHash = () => {
      if (window.location.hash.startsWith("#audit")) setStateRaw(parseAuditState(window.location.hash));
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const setState = (patch: Partial<AuditState>) => {
    // Any other filter change leaves the one-entry view.
    const next = { ...state, page: 0, id: 0, ...patch };
    setStateRaw(next);
    setNow(Date.now());
    navigate(auditStateToHash(next), true);
  };

  const params = buildAuditParams(state, pageSize, now);
  const auditQ = useQuery({
    queryKey: ["governance", "audit", params],
    queryFn: () => api.get<AuditPageResponse>(`/api/audit?${params}`),
    placeholderData: keepPreviousData,
  });
  const actionsQ = useQuery({
    queryKey: ["governance", "audit-actions"],
    queryFn: () => api.get<{ actions: { action: string; count: number }[] }>("/api/audit/actions"),
  });
  const options = useMemo(() => actionOptions(actionsQ.data?.actions ?? []), [actionsQ.data]);

  const rows = auditQ.data?.items ?? [];
  const total = auditQ.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const page = state.page;

  return (
    <PageLayout archetype="fluid">
      <Card>
        <CardHeader>
          <CardTitle>{title}</CardTitle>
          {state.id > 0 && (
            <span className="text-xs text-[var(--text-muted)]" data-testid="audit-one-entry">
              Entry #{state.id} only ·{" "}
              <button type="button" className="text-[var(--accent)] hover:underline cursor-pointer" onClick={() => setState({ id: 0 })}>
                Show all
              </button>
            </span>
          )}
        </CardHeader>
        {/* One filter row; controls are w-full inside fixed-width wrappers (cn does not merge width classes). */}
        <div data-testid="audit-filters" className="flex flex-row flex-wrap items-center gap-2 border-b border-[var(--line-subtle)] px-[20px] py-3">
          <div className="w-40 shrink-0">
            <Select aria-label="Time range" value={state.range} onChange={(e) => setState({ range: e.target.value as RangeKey })} className="text-xs">
              <option value="1h">Last 1h</option>
              <option value="24h">Last 24h</option>
              <option value="7d">Last 7d</option>
              <option value="30d">Last 30d</option>
              <option value="all">All time</option>
              <option value="custom">Custom…</option>
            </Select>
          </div>
          {state.range === "custom" && (
            <>
              <div className="w-52 shrink-0">
                <Input type="datetime-local" step={1} aria-label="From" value={state.from} onChange={(e) => setState({ from: e.target.value })} className="text-xs" />
              </div>
              <div className="w-52 shrink-0">
                <Input type="datetime-local" step={1} aria-label="To" value={state.to} onChange={(e) => setState({ to: e.target.value })} className="text-xs" />
              </div>
            </>
          )}
          <div className="w-48 shrink-0">
            <Input value={state.actor} onChange={(e) => setState({ actor: e.target.value })} placeholder="Actor" aria-label="Filter by actor" className="text-xs" />
          </div>
          <div className="w-48 shrink-0">
            <Select aria-label="Filter by action" value={state.action} onChange={(e) => setState({ action: e.target.value })} className="text-xs">
              <option value="">All actions</option>
              {state.action && !options.some((o) => o.value === state.action) && <option value={state.action}>{state.action}</option>}
              {options.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="w-48 shrink-0">
            <Input value={state.target} onChange={(e) => setState({ target: e.target.value })} placeholder="Target" aria-label="Filter by target" className="text-xs" />
          </div>
          <div className="relative flex-1 min-w-[16rem]">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <Input
              value={state.q}
              onChange={(e) => setState({ q: e.target.value })}
              placeholder="Search actor, action, target, detail"
              aria-label="Search audit log"
              className="pl-8 text-xs"
            />
          </div>
          <Button
            size="sm"
            variant="secondary"
            className="shrink-0"
            onClick={() => {
              setNow(Date.now());
              void auditQ.refetch();
              void actionsQ.refetch();
            }}
            disabled={auditQ.isFetching}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
        <CardBody className="p-0">
          {auditQ.isLoading ? (
            <div className="p-4 space-y-2">
              <Skeleton className="h-7 w-full" />
              <Skeleton className="h-7 w-full" />
              <Skeleton className="h-7 w-full" />
            </div>
          ) : auditQ.isError ? (
            <div className="p-4">
              <FieldError message={auditQ.error instanceof Error ? auditQ.error.message : "Failed to load audit log."} />
            </div>
          ) : rows.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No matching audit entries" description="Clear the search or filters to view all events." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Who</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id} className="cursor-pointer" onClick={() => setOpen(r)}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap font-mono">{formatStamp(r.at_ms)}</td>
                      <td className="font-medium text-[var(--text-primary)] whitespace-nowrap">{r.actor}</td>
                      <td className="font-mono text-[var(--text-primary)] whitespace-nowrap">{r.action}</td>
                      <td className="font-mono text-[var(--text-secondary)] truncate max-w-xs">{r.target}</td>
                      <td className="text-[var(--text-secondary)] truncate max-w-md">
                        {r.new_value !== undefined && r.new_value !== null ? <ChangeCell e={r} /> : <DetailCell e={r} />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <PagerFooter
            page={page}
            pages={pages}
            total={total}
            unit="entries"
            pageSize={pageSize}
            sizes={PAGE_SIZES}
            onPageSize={(n) => {
              savePageSize(n);
              setPageSize(n);
              setState({ page: 0 });
            }}
            onPage={(n) => setState({ page: n })}
          />
        </CardBody>
      </Card>
      <Dialog open={open !== null} onOpenChange={(o) => !o && setOpen(null)} title={open ? open.action : "Audit entry"} maxWidth="max-w-2xl">
        {open && (
          <dl className="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-2 text-xs">
            <dt className="text-[var(--text-muted)]">Time</dt>
            <dd className="font-mono m-0">{formatStamp(open.at_ms)}</dd>
            <dt className="text-[var(--text-muted)]">Who</dt>
            <dd className="m-0 break-all">{open.actor}</dd>
            <dt className="text-[var(--text-muted)]">Action</dt>
            <dd className="font-mono m-0">{open.action}</dd>
            <dt className="text-[var(--text-muted)]">Target</dt>
            <dd className="font-mono m-0 break-all whitespace-pre-wrap">{open.target || "—"}</dd>
            <dt className="text-[var(--text-muted)]">Detail</dt>
            <dd className="m-0 break-words whitespace-pre-wrap">{open.detail ? <DetailCell e={open} /> : "—"}</dd>
            {open.new_value !== undefined && open.new_value !== null && (
              <>
                <dt className="text-[var(--text-muted)]">Change</dt>
                <dd className="m-0 break-words whitespace-pre-wrap"><ChangeCell e={open} /></dd>
              </>
            )}
            <dt className="text-[var(--text-muted)]">ID</dt>
            <dd className="font-mono m-0">{open.id}</dd>
          </dl>
        )}
      </Dialog>
    </PageLayout>
  );
}
