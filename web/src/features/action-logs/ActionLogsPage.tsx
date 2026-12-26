// SPDX-License-Identifier: AGPL-3.0-only

import { sourceHref } from "../runs/RunSource";
import { ChevronLeft, ChevronRight, ChevronsLeft } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState } from "../../components/ui/Card";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { when } from "../../lib/format";
import type { RoutePageProps } from "../../router/routes";
import type { LogSearch } from "../../api/types";
import { LogKind, lineClass } from "./LogKind";
const kinds = [
  ["", "Any"],
  ["problems", "Problems (run went wrong)"],
  ["alerts", "Alerts (info / warn / fatal)"],
  ["runtime", "runtime"],
  ["outcome", "run outcome"],
  ["log", "log"],
  ["info", "info"],
  ["warn", "warn"],
  ["fatal", "fatal"],
  ["step", "step start/end"],
  ["report", "report"],
];
const initial = { q: "", book: "", host: "", kind: "", days: "7" };
export function ActionLogsPage({ me }: RoutePageProps) {
  const [form, setForm] = useState(initial);
  const [filters, setFilters] = useState(initial);
  // Cursors of the pages shown so far; "" is the newest page.
  const [stack, setStack] = useState([""]);
  const [error, setError] = useState("");
  const cursor = stack[stack.length - 1];
  const params = new URLSearchParams(cursor ? { ...filters, cursor } : filters);
  const allowed = me.permissions.includes("view");
  const query = useQuery({
    queryKey: ["logs", params.toString()],
    queryFn: () => api.get<LogSearch>(`/api/action-logs?${params}`),
    enabled: allowed,
  });
  if (!allowed) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  function search(next = form) {
    setForm(next);
    const trimmed = { ...next, q: next.q.trim(), host: next.host.trim(), book: next.book.trim() };
    if (trimmed.q.length === 1) {
      setError("Type at least 2 characters.");
      return;
    }
    setError("");
    const sameFilters = new URLSearchParams(trimmed).toString() === new URLSearchParams(filters).toString();
    if (!cursor && sameFilters) void query.refetch();
    setFilters(trimmed);
    setStack([""]);
  }
  const { data } = query;
  const hits = data?.hits ?? [];
  const older = data?.has_more ? data.next_cursor : null;
  const pager = data && (
    <div className="flex items-center gap-1 whitespace-nowrap">
      <Button size="sm" variant="ghost" aria-label="Newest" disabled={stack.length === 1} onClick={() => setStack([""])}>
        <ChevronsLeft className="h-3.5 w-3.5" />
      </Button>
      <Button size="sm" variant="ghost" aria-label="Newer" disabled={stack.length === 1} onClick={() => setStack(stack.slice(0, -1))}>
        <ChevronLeft className="h-3.5 w-3.5" /> Newer
      </Button>
      <span>Page {stack.length}</span>
      <Button size="sm" variant="ghost" aria-label="Older" disabled={older == null} onClick={() => older != null && setStack([...stack, older])}>
        Older <ChevronRight className="h-3.5 w-3.5" />
      </Button>
    </div>
  );
  return (
    <PageLayout archetype="fluid">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Action Logs</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Search the lines that ActionBook, ActionFlow and ActionPage (report) runs wrote: log(), info(),
              warn(), fatal() and report() output, STEP start and end, runtime errors and the run outcome. A host
              filter shows book runs only, since flows and reports run on VSERV. VSERV and VGENT program logs (vserv.log, vgent.log) are not
              here.
            </p>
          </div>
          <a className="text-xs text-[var(--accent)]" href="#settings/limits">
            Action log limits
          </a>
        </CardHeader>
        <CardBody className="space-y-4">
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              search();
            }}
          >
            {(["q", "book", "host"] as const).map((key) => (
              <div className="flex-1 min-w-36" key={key}>
                <Label htmlFor={key}>{{ q: "Text", book: "Book / workflow / report", host: "Host" }[key]}</Label>
                <Input
                  id={key}
                  value={form[key]}
                  placeholder={{ q: "timeout, disk, …", book: "name contains", host: "hostname contains" }[key]}
                  maxLength={key === "q" ? 1000 : undefined}
                  onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                />
              </div>
            ))}
            <div>
              <Label htmlFor="kind">Kind</Label>
              <Select id="kind" value={form.kind} onChange={(e) => search({ ...form, kind: e.target.value })}>
                {kinds.map(([id, title]) => (
                  <option key={id} value={id}>
                    {title}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="days">Days per page</Label>
              <Select id="days" value={form.days} onChange={(e) => search({ ...form, days: e.target.value })}>
                {[1, 7, 30].map((d) => (
                  <option key={d} value={d}>
                    {d} {d === 1 ? "day" : "days"}
                  </option>
                ))}
              </Select>
            </div>
            <Button type="submit" variant="primary">
              Search
            </Button>
          </form>
          <FieldError message={error || query.error?.message} />
          {query.isFetching && <span role="status">Searching…</span>}
          <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--ink-2)]">
            {data && (
              <span className="mr-auto">
                {hits.length} {hits.length === 1 ? "line" : "lines"} from {data.runs_scanned} runs started{" "}
                {when(data.from_ms)} – {data.until_ms ? when(data.until_ms) : "now"}, newest first
                {data.partial && " · search stopped at its time or size limit"}
              </span>
            )}
            {pager}
          </div>
          {data && (
            <div className="overflow-x-auto">
              <table className="virca-table run-logs">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Action</th>
                    <th>Host</th>
                    <th>Step</th>
                    <th>Kind</th>
                    <th>Text</th>
                  </tr>
                </thead>
                <tbody>
                  {hits.map((hit, i) => (
                    <tr key={i} data-line={lineClass(hit)}>
                      <td>{when(hit.time_ms)}</td>
                      <td>
                        <a
                          className="text-[var(--accent)] hover:underline"
                          href={
                            hit.source === "page"
                              ? `#pages/run/${encodeURIComponent(hit.id)}`
                              : `#runs/${hit.source === "flow" ? "flow" : "exec"}/${encodeURIComponent(hit.id)}`
                          }
                        >
                          {hit.name}
                          {hit.version ? ` v${hit.version}` : ""}
                        </a>
                        {hit.source !== "book" && ` ${hit.source}`}
                        {hit.version > 0 && hit.source !== "page" && (
                          <>
                            {" "}
                            <a className="text-xs text-[var(--text-muted)] hover:underline" href={sourceHref(hit.source === "flow" ? "flow" : "book", hit.name, hit.version)}>
                              source
                            </a>
                          </>
                        )}
                      </td>
                      <td>{hit.hostname}</td>
                      <td>{hit.step}</td>
                      <td>
                        <LogKind line={hit} />
                      </td>
                      <td>{hit.text}</td>
                    </tr>
                  ))}
                  {!hits.length && (
                    <tr>
                      <td colSpan={6}>Nothing found.</td>
                    </tr>
                  )}
                </tbody>
              </table>
              {pager && <div className="flex justify-end border-t border-[var(--border-default)] px-3 py-2 text-xs">{pager}</div>}
            </div>
          )}
        </CardBody>
      </Card>
    </PageLayout>
  );
}
