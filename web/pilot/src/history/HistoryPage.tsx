// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ChevronsLeft } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api } from "../../../src/api/client";
import { Badge } from "../../../src/components/ui/Badge";
import { Button } from "../../../src/components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../../src/components/ui/Card";
import { ErrorNotice } from "../../../src/components/ui/ErrorNotice";
import { Input, Label, Select } from "../../../src/components/ui/Input";
import { when } from "../../../src/lib/format";
import type { PilotRoute } from "../route";
import { dayStartMs } from "../traces/TracesPage";

export interface HistoryEntry {
  id: number;
  at_ms: number;
  actor: string;
  action: string;
  target: string;
  keys: string[];
}

const ACTION_LABEL: Record<string, string> = {
  "llm.settings": "Settings changed",
  "llm.key_set": "API key set",
  "llm.key_removed": "API key removed",
  "llm.test": "Connection tested",
  "llm.models": "Models listed",
  "ai.enabled": "AI turned on or off",
  "ai.profile.upsert": "Profile saved",
  "ai.profile.delete": "Profile deleted",
  "ai.routes.update": "Routing changed",
};

const hashFor = (f: Record<string, string>) => {
  const q = new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString();
  return `#history${q ? `?${q}` : ""}`;
};

/** Settings history: who changed what, newest first. Names only; values are never recorded here. */
export function HistoryPage({ route }: { route: PilotRoute }) {
  const filters = {
    actor: route.query.get("actor") ?? "",
    action: route.query.get("action") ?? "",
    q: route.query.get("q") ?? "",
    from: route.query.get("from") ?? "",
    to: route.query.get("to") ?? "",
  };
  const before = route.query.get("before") ?? "";
  const pageNo = Number(route.query.get("page") ?? "1") || 1;
  const [draft, setDraft] = useState(filters);
  const params = new URLSearchParams({ limit: "50" });
  for (const k of ["actor", "action", "q"] as const) if (filters[k]) params.set(k, filters[k]);
  const since = dayStartMs(filters.from);
  const until = dayStartMs(filters.to);
  if (since !== null) params.set("since_ms", String(since));
  if (until !== null) params.set("until_ms", String(until + 86_400_000));
  if (before) params.set("before", before);
  const q = useQuery({
    queryKey: ["pilot", "history", params.toString()],
    queryFn: () => api.get<{ entries: HistoryEntry[]; next: number | null; actions: string[] }>(`/api/history?${params}`),
  });
  function apply(e: FormEvent) {
    e.preventDefault();
    window.location.hash = hashFor(draft);
  }
  const pager = q.data && (before || q.data.next !== null) && (
    <div className="flex items-center gap-1 whitespace-nowrap text-xs">
      <Button size="sm" variant="ghost" disabled={!before} onClick={() => { window.location.hash = hashFor(filters); }}>
        <ChevronsLeft className="h-3.5 w-3.5" /> Newest
      </Button>
      <Button size="sm" variant="ghost" disabled={!before} onClick={() => window.history.back()}>
        <ChevronLeft className="h-3.5 w-3.5" /> Newer
      </Button>
      <span>Page {pageNo}</span>
      <Button
        size="sm"
        variant="ghost"
        disabled={q.data.next === null}
        onClick={() => { window.location.hash = hashFor({ ...filters, before: String(q.data!.next), page: String(pageNo + 1) }); }}
      >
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
              Who changed this VPILOT's AI settings, profiles and routing, and who tested a connection. Changed setting
              names are listed; values, keys and their hints never are.
            </p>
          </div>
        </CardHeader>
        <CardBody>
          <form onSubmit={apply} className="flex flex-wrap items-end gap-3" aria-label="History filters">
            <div>
              <Label htmlFor="hi-actor">Who</Label>
              <Input id="hi-actor" value={draft.actor} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="hi-action">Action</Label>
              <Select id="hi-action" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
                <option value="">Any</option>
                {Object.entries(ACTION_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </Select>
            </div>
            <div>
              <Label htmlFor="hi-q">Setting or target</Label>
              <Input id="hi-q" placeholder="llm.daily" value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="hi-from">From</Label>
              <Input id="hi-from" type="date" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="hi-to">To</Label>
              <Input id="hi-to" type="date" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
            </div>
            <Button type="submit" variant="primary">Filter</Button>
          </form>
        </CardBody>
      </Card>
      {q.error ? (
        <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>
      ) : !q.data ? (
        <Skeleton className="h-40 w-full" />
      ) : q.data.entries.length === 0 && !before ? (
        <EmptyState title="No changes recorded" />
      ) : (
        <Card>
          <CardHeader>
            <span className="text-xs text-[var(--ink-2)]" role="status">
              {q.data.entries.length} {q.data.entries.length === 1 ? "entry" : "entries"} on this page
              {q.data.next !== null ? " · more available" : before ? " · oldest page" : ""}
            </span>
            {pager}
          </CardHeader>
          <CardBody className="p-0">
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Settings</th></tr></thead>
                <tbody>
                  {q.data.entries.map((e) => (
                    <tr key={e.id}>
                      <td className="whitespace-nowrap">{when(e.at_ms)}</td>
                      <td>{e.actor}</td>
                      <td><Badge tone="neutral">{ACTION_LABEL[e.action] ?? e.action}</Badge></td>
                      <td>{e.target}</td>
                      <td className="font-mono text-xs [overflow-wrap:anywhere]">{e.keys.join(", ") || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {pager && <div className="flex justify-end border-t border-[var(--border-default)] px-3 py-2">{pager}</div>}
            </div>
          </CardBody>
        </Card>
      )}
    </div>
  );
}
