// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ChevronsLeft } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../../components/ui/Card";
import { ErrorNotice } from "../../../components/ui/ErrorNotice";
import { Input, Label } from "../../../components/ui/Input";
import { when } from "../../../lib/format";
import type { SettingsSubPageProps } from "../SettingsLayout";

/** A configuration change: one audit log entry with its old and new value. */
export interface SettingChange {
  id: number;
  at_ms: number;
  actor: string;
  action: string;
  key: string;
  detail: string;
  /** null: did not exist before. */
  old: string | null;
  new: string;
  secret: boolean;
}

interface HistoryResponse {
  entries: SettingChange[];
  total: number;
  offset: number;
  limit: number;
  own_history: { label: string; what: string; href: string }[];
}

const PAGE = 50;

interface Filters {
  prefix: string;
  actor: string;
  from: string;
  to: string;
}

/** Local midnight of a yyyy-mm-dd day. */
function dayStartMs(day: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).getTime() : null;
}

function Value({ v, empty }: { v: string; empty: string }) {
  if (!v) return <span className="text-[var(--text-muted)]">{empty}</span>;
  return <span className="font-mono text-xs [overflow-wrap:anywhere]">{v.length > 300 ? `${v.slice(0, 300)}…` : v}</span>;
}

/** Settings → Settings history: every VSERV setting change, newest first. Secrets only as "changed". */
export function SettingsHistoryPage(_props: SettingsSubPageProps) {
  const empty: Filters = { prefix: "", actor: "", from: "", to: "" };
  const [filters, setFilters] = useState<Filters>(empty);
  const [draft, setDraft] = useState<Filters>(empty);
  const [page, setPage] = useState(0);
  const params = new URLSearchParams({ limit: String(PAGE) });
  if (filters.prefix) params.set("prefix", filters.prefix);
  if (filters.actor) params.set("actor", filters.actor);
  const since = dayStartMs(filters.from);
  const until = dayStartMs(filters.to);
  if (since !== null) params.set("since_ms", String(since));
  if (until !== null) params.set("until_ms", String(until + 86_400_000));
  if (page > 0) params.set("offset", String(page * PAGE));
  const q = useQuery({
    queryKey: ["settings", "history", params.toString()],
    queryFn: () => api.get<HistoryResponse>(`/api/settings/history?${params}`),
  });
  function apply(e: FormEvent) {
    e.preventDefault();
    setFilters(draft);
    setPage(0);
  }
  const more = q.data ? (page + 1) * PAGE < q.data.total : false;
  const pager = q.data && (page > 0 || more) && (
    <div className="flex items-center gap-1 whitespace-nowrap text-xs">
      <Button size="sm" variant="ghost" disabled={page === 0} onClick={() => setPage(0)}>
        <ChevronsLeft className="h-3.5 w-3.5" /> Newest
      </Button>
      <Button size="sm" variant="ghost" disabled={page === 0} onClick={() => setPage((n) => n - 1)}>
        <ChevronLeft className="h-3.5 w-3.5" /> Newer
      </Button>
      <span>Page {page + 1}</span>
      <Button size="sm" variant="ghost" disabled={!more} onClick={() => setPage((n) => n + 1)}>
        Older <ChevronRight className="h-3.5 w-3.5" />
      </Button>
    </div>
  );
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Settings history</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              The configuration changes in the <a className="text-[var(--accent)] hover:underline" href="#audit">Audit Log</a>,
              newest first: settings, VPILOT instances (vpilot.&lt;name&gt;), users (user.&lt;name&gt;), MCP tokens
              (token.&lt;name&gt;) and roles (role.&lt;name&gt;), each with who changed it and its old and new value. Secret
              values (passwords, tokens, sealed values, webhook URLs) show only as changed. A VPILOT's AI settings are in
              its VPILOT console's Settings history.
            </p>
          </div>
        </CardHeader>
        <CardBody>
          <form onSubmit={apply} className="flex flex-wrap items-end gap-3" aria-label="History filters">
            <div>
              <Label htmlFor="sh-prefix">Key starts with</Label>
              <Input id="sh-prefix" placeholder="notify." value={draft.prefix} onChange={(e) => setDraft({ ...draft, prefix: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="sh-actor">Who</Label>
              <Input id="sh-actor" value={draft.actor} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="sh-from">From</Label>
              <Input id="sh-from" type="date" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="sh-to">To</Label>
              <Input id="sh-to" type="date" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
            </div>
            <Button type="submit" variant="primary">Filter</Button>
          </form>
          {q.data && q.data.own_history.length > 0 && (
            <p className="mt-3 mb-0 text-xs text-[var(--text-muted)]" data-testid="own-history">
              With their own history (versions, diff, revert):{" "}
              {q.data.own_history.map((o, i) => (
                <span key={o.href}>
                  {i > 0 && " · "}
                  <a className="text-[var(--accent)] hover:underline" href={o.href} title={o.what}>{o.label}</a>
                </span>
              ))}
            </p>
          )}
        </CardBody>
      </Card>
      {q.error ? (
        <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>
      ) : !q.data ? (
        <Skeleton className="h-40 w-full" />
      ) : q.data.entries.length === 0 && page === 0 ? (
        <EmptyState title="No changes recorded" />
      ) : (
        <Card>
          <CardHeader>
            <span className="text-xs text-[var(--ink-2)]" role="status">
              {q.data.total} {q.data.total === 1 ? "change" : "changes"}
            </span>
            {pager}
          </CardHeader>
          <CardBody className="p-0">
            <div className="overflow-x-auto" role="region" aria-label="Settings history" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>When</th><th>Who</th><th>Key</th><th>Old</th><th>New</th><th /></tr></thead>
                <tbody>
                  {q.data.entries.map((e) => (
                    <tr key={e.id}>
                      <td className="whitespace-nowrap">{when(e.at_ms)}</td>
                      <td className="font-mono text-xs">{e.actor}</td>
                      <td className="font-mono text-xs">{e.key}</td>
                      {e.secret ? (
                        <td colSpan={2}><Badge tone="neutral">changed</Badge> <span className="text-xs text-[var(--text-muted)]">secret, value not shown</span></td>
                      ) : (
                        <>
                          <td>{e.old === null ? <span className="text-[var(--text-muted)]">(not set)</span> : <Value v={e.old} empty="(empty)" />}</td>
                          <td><Value v={e.new} empty="(empty)" /></td>
                        </>
                      )}
                      <td className="text-right">
                        <a className="text-xs text-[var(--accent)] hover:underline whitespace-nowrap" href={`#audit?id=${e.id}`}>Audit Log</a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardBody>
        </Card>
      )}
    </div>
  );
}
