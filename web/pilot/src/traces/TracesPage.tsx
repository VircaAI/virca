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
import { vservHref } from "../vserv";

export interface TraceRun {
  run_id: string;
  kind: "ask" | "schedule" | "incident" | "chat" | "other";
  ref: string;
  started_ms: number;
  consumer: string;
  owner: string;
  model: string;
  turns: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  duration_ms: number;
  tool_calls: number;
  result: "ok" | "error";
  error: string;
}

interface TraceSpan {
  call_id: string;
  tool_name: string;
  input: unknown;
  output: string;
  duration_ms: number;
  is_error: boolean;
  truncated: boolean;
}

interface TraceEntry {
  turn_no: number;
  created_ms: number;
  model: string;
  stop_reason: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cost_micros: number;
  error: string;
  user_input: string;
  assistant_text: string;
  spans: TraceSpan[];
}

interface TraceDetail {
  run_id: string;
  consumer: string;
  owner: string;
  prompt_id?: string;
  prompt_hash?: string;
  summary: {
    turns: number;
    tool_calls: number;
    latency_ms: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  };
  entries: TraceEntry[];
}

const KINDS = ["ask", "schedule", "incident", "chat", "other"] as const;
/** Runs per page. */
const PAGE = 50;

/** Local midnight of a `YYYY-MM-DD` date input, or null. */
export function dayStartMs(day: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).getTime() : null;
}

const PERIODS = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, all: 0 } as const;

/**
 * Opens a VIRCA address in the VIRCA tab that opened this console (and brings it forward); without
 * one (the console was opened directly) the link navigates normally.
 */
export function openInVirca(e: { preventDefault: () => void }, href: string, opener: Window | null = window.opener) {
  try {
    if (opener && !opener.closed && opener.location.origin === window.location.origin) {
      e.preventDefault();
      opener.location.assign(href);
      opener.focus();
    }
  } catch {
    // Another origin: follow the link here.
  }
}

/** A source reference as a link into VSERV's Web UI: `ask:12` opens Ask #12. */
export function RefLink({ value }: { value: string }) {
  const [kind, id] = value.split(":");
  if (!id) return <span className="text-[var(--ink-3)]">-</span>;
  const target = kind === "ask" ? `#ask/${id}` : kind === "schedule" ? `#schedules/${id}` : kind === "incident" ? `#incidents/${id}` : "";
  const label = `${kind} #${id}`;
  return target ? <a href={vservHref(target)} className="text-[var(--accent)] hover:underline">{label}</a> : <span>{label}</span>;
}

function seconds(ms: number) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`;
}

export function TracesPage({ route }: { route: PilotRoute }) {
  if (route.id) return <TraceDetailView id={route.id} />;
  return <TraceList query={route.query} />;
}

function hashFor(filters: Record<string, string>) {
  const q = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
  return `#traces${q ? `?${q}` : ""}`;
}

function TraceList({ query }: { query: URLSearchParams }) {
  const filters = {
    period: query.get("period") ?? "24h",
    from: query.get("from") ?? "",
    to: query.get("to") ?? "",
    kind: query.get("kind") ?? "",
    model: query.get("model") ?? "",
    result: query.get("result") ?? "",
    ref: query.get("ref") ?? "",
  };
  const before = query.get("before") ?? "";
  // A reference (from VSERV's "trace" link) looks across the whole retention.
  const period = filters.ref && !query.get("period") ? "all" : filters.period;
  const [draft, setDraft] = useState(filters);
  const params = new URLSearchParams();
  if (period === "custom") {
    const since = dayStartMs(filters.from);
    const until = dayStartMs(filters.to);
    if (since !== null) params.set("since_ms", String(since));
    if (until !== null) params.set("until_ms", String(until + 86_400_000));
  } else {
    const span = PERIODS[period as keyof typeof PERIODS] ?? PERIODS["24h"];
    if (span) params.set("since_ms", String(Date.now() - span - (Date.now() % 60_000)));
  }
  for (const k of ["kind", "model", "result", "ref"] as const) if (filters[k]) params.set(k, filters[k]);
  params.set("limit", String(PAGE));
  if (before) params.set("before", before);
  const list = useQuery({
    // The rolling window's start moves every minute; the key names the period, not the time.
    queryKey: ["pilot", "traces", params.toString().replace(/since_ms=\d+/, period)],
    queryFn: () => api.get<{ runs: TraceRun[]; next: string | null; retention_days: number }>(`/api/traces?${params}`),
    refetchInterval: before ? false : 30_000,
  });
  const pageNo = Number(query.get("page") ?? "1") || 1;

  function apply(e: FormEvent) {
    e.preventDefault();
    window.location.hash = hashFor(draft);
  }

  const pager = list.data && (before || list.data.next) && (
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
        disabled={!list.data.next}
        onClick={() => { window.location.hash = hashFor({ ...filters, before: list.data!.next!, page: String(pageNo + 1) }); }}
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
            <CardTitle>Traces</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Every AI run this VPILOT handled: Asks, AI schedules, incident AI and Web AI chat. Newest first; open a run
              for its turns and tool calls.
            </p>
          </div>
        </CardHeader>
        <CardBody>
          <form onSubmit={apply} className="flex flex-wrap items-end gap-3" aria-label="Trace filters">
            <div>
              <Label htmlFor="tr-period">Period</Label>
              <Select id="tr-period" value={draft.period} onChange={(e) => setDraft({ ...draft, period: e.target.value })}>
                <option value="1h">Last hour</option>
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
                <option value="all">All kept</option>
                <option value="custom">From – to</option>
              </Select>
            </div>
            {draft.period === "custom" && (
              <>
                <div>
                  <Label htmlFor="tr-from">From</Label>
                  <Input id="tr-from" type="date" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
                </div>
                <div>
                  <Label htmlFor="tr-to">To</Label>
                  <Input id="tr-to" type="date" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
                </div>
              </>
            )}
            <div>
              <Label htmlFor="tr-kind">Kind</Label>
              <Select id="tr-kind" value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value })}>
                <option value="">Any</option>
                {KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
              </Select>
            </div>
            <div>
              <Label htmlFor="tr-result">Result</Label>
              <Select id="tr-result" value={draft.result} onChange={(e) => setDraft({ ...draft, result: e.target.value })}>
                <option value="">Any</option>
                <option value="ok">ok</option>
                <option value="error">error</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="tr-model">Model</Label>
              <Input id="tr-model" value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="tr-ref">Reference</Label>
              <Input id="tr-ref" placeholder="ask:12" value={draft.ref} onChange={(e) => setDraft({ ...draft, ref: e.target.value })} />
            </div>
            <Button type="submit" variant="primary">Filter</Button>
          </form>
        </CardBody>
      </Card>
      {list.error ? (
        <ErrorNotice onRetry={() => void list.refetch()}>{list.error.message}</ErrorNotice>
      ) : !list.data ? (
        <Skeleton className="h-40 w-full" />
      ) : list.data.runs.length === 0 && !before ? (
        <EmptyState title="No traces" description={`Run traces are kept ${list.data.retention_days} days.`} />
      ) : (
        <Card>
          <CardHeader>
            <span className="text-xs text-[var(--ink-2)]" role="status">
              {list.data.runs.length} {list.data.runs.length === 1 ? "run" : "runs"} on this page
              {list.data.next ? " · more available" : before ? " · oldest page" : ""} · traces are kept {list.data.retention_days} days
            </span>
            {pager}
          </CardHeader>
          <CardBody className="p-0"><div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  {["Started", "Kind", "Reference", "Model", "Turns", "Tokens", "Cost", "Result", "Took"].map((h) => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {list.data.runs.map((r) => (
                  <tr key={r.run_id}>
                    <td className="whitespace-nowrap">
                      <a href={`#traces/${encodeURIComponent(r.run_id)}`} className="text-[var(--accent)] hover:underline">{when(r.started_ms)}</a>
                    </td>
                    <td>{r.kind}</td>
                    <td><RefLink value={r.ref} /></td>
                    <td>{r.model}</td>
                    <td>{r.turns}</td>
                    <td>{(r.input_tokens + r.output_tokens).toLocaleString()}</td>
                    <td>${r.cost_usd.toFixed(4)}</td>
                    <td>
                      <Badge tone={r.result === "ok" ? "ok" : "danger"}>{r.result}</Badge>
                    </td>
                    <td>{seconds(r.duration_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {pager && <div className="flex justify-end border-t border-[var(--border-default)] px-3 py-2">{pager}</div>}
          </div></CardBody>
        </Card>
      )}
    </div>
  );
}

function TraceDetailView({ id }: { id: string }) {
  const trace = useQuery({
    queryKey: ["pilot", "trace", id],
    queryFn: () => api.get<TraceDetail>(`/api/traces/${encodeURIComponent(id)}`),
  });
  if (trace.error) return <ErrorNotice>{trace.error.message}</ErrorNotice>;
  if (!trace.data) return <Skeleton className="h-40 w-full" />;
  const t = trace.data;
  const ref = t.run_id.match(/^(ask|sched|inc)_(\d+)_/);
  const refValue = ref ? `${ref[1] === "sched" ? "schedule" : ref[1] === "inc" ? "incident" : "ask"}:${ref[2]}` : "";
  return (
    <div className="virca-sections">
      <a href="#traces" className="text-xs text-[var(--accent)] hover:underline">All traces</a>
      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>Run {t.run_id}</CardTitle>
          {refValue && <RefLink value={refValue} />}
        </CardHeader>
        <CardBody>
          <p className="m-0 text-xs text-[var(--ink-2)]">
            {t.consumer} · {t.owner} · {t.summary.turns} turns · {t.summary.tool_calls} tool calls ·{" "}
            {(t.summary.input_tokens + t.summary.output_tokens).toLocaleString()} tokens · ${t.summary.cost_usd.toFixed(4)} ·{" "}
            {seconds(t.summary.latency_ms)}
          </p>
          {t.prompt_hash && (
            <p className="mt-1 mb-0 text-xs text-[var(--ink-2)]">
              Prompt {t.prompt_id || "-"} ·{" "}
              <a
                href={vservHref(`#settings/aiharness?hash=${t.prompt_hash}`)}
                onClick={(e) => openInVirca(e, vservHref(`#settings/aiharness?hash=${t.prompt_hash}`))}
                className="font-mono text-[var(--accent)] hover:underline"
                title="Open in VIRCA's AI harness: the prompt and overlay versions behind this hash"
              >
                {t.prompt_hash.slice(0, 12)}…
              </a>
            </p>
          )}
          <p className="mt-1 mb-0 text-xs text-[var(--ink-3)]">Message bodies were masked when they were recorded.</p>
        </CardBody>
      </Card>
      {t.entries.map((e) => (
        <Card key={e.turn_no}>
          <CardHeader className="flex-wrap">
            <CardTitle>Turn {e.turn_no}</CardTitle>
            <span className="text-xs text-[var(--ink-3)]">
              {when(e.created_ms)} · {e.model} · {e.stop_reason} · {(e.input_tokens + e.output_tokens).toLocaleString()} tokens ·{" "}
              {seconds(e.latency_ms)}
            </span>
          </CardHeader>
          <CardBody className="space-y-2 text-xs">
            {e.error && <ErrorNotice>{e.error}</ErrorNotice>}
            {e.user_input && <Block title="Input" text={e.user_input} />}
            {e.assistant_text && <Block title="Answer" text={e.assistant_text} />}
            {e.spans.map((s) => (
              <details key={s.call_id} className="rounded border border-[var(--line-default)] p-2">
                <summary className="cursor-pointer">
                  {s.tool_name} · {seconds(s.duration_ms)}
                  {s.is_error && <Badge tone="danger" className="ml-2">error</Badge>}
                  {s.truncated && <Badge tone="warn" className="ml-2">truncated</Badge>}
                </summary>
                <Block title="Arguments" text={JSON.stringify(s.input, null, 2)} />
                <Block title="Result" text={s.output} />
              </details>
            ))}
          </CardBody>
        </Card>
      ))}
    </div>
  );
}

function Block({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <div className="font-medium text-[var(--ink-2)]">{title}</div>
      <pre className="m-0 max-h-80 overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-surface-2)] p-2 [overflow-wrap:anywhere]">{text}</pre>
    </div>
  );
}
