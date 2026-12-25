// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api } from "../../../src/api/client";
import { Badge, type BadgeTone } from "../../../src/components/ui/Badge";
import { Button } from "../../../src/components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../../src/components/ui/Card";
import { ErrorNotice } from "../../../src/components/ui/ErrorNotice";
import { Input, Label } from "../../../src/components/ui/Input";
import { ReportChart } from "../../../src/features/reports/ReportChart";
import type { PilotRoute } from "../route";

export interface UsageRow {
  name?: string;
  day?: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  tokens: number;
  cost_usd: number;
}

export interface Budget {
  name: string;
  label: string;
  unit: "tokens" | "usd";
  used: number;
  limit: number;
  pct: number;
  state: "ok" | "warning" | "exhausted" | "unlimited";
  message: string;
}

export interface UsageReport {
  from: string;
  to: string;
  today: string;
  timezone: string;
  daily: UsageRow[];
  by_model: UsageRow[];
  by_consumer: UsageRow[];
  by_requester: UsageRow[];
  budgets: Budget[];
  warn_pct: number;
}

const TONE: Record<Budget["state"], BadgeTone> = { ok: "ok", warning: "warn", exhausted: "danger", unlimited: "neutral" };
const STATE_LABEL: Record<Budget["state"], string> = {
  ok: "OK",
  warning: "Near the limit",
  exhausted: "Exhausted · resets at 00:00",
  unlimited: "Unlimited",
};

const amount = (v: number, unit: Budget["unit"]) =>
  unit === "usd" ? `$${v.toFixed(v < 1 ? 4 : 2)}` : Math.round(v).toLocaleString();

function BudgetMeter({ b }: { b: Budget }) {
  const pct = Math.min(100, b.pct);
  const bar = b.state === "exhausted" ? "var(--danger)" : b.state === "warning" ? "var(--warn)" : "var(--ok)";
  return (
    <div className="space-y-1" data-testid={`budget-${b.name}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-[var(--ink-1)]">{b.label}</span>
        <Badge tone={TONE[b.state]}>{STATE_LABEL[b.state]}</Badge>
      </div>
      {b.state !== "unlimited" && (
        <div className="h-2 rounded-full bg-[var(--bg-surface-2)] overflow-hidden" role="meter" aria-valuenow={b.pct} aria-valuemin={0} aria-valuemax={100} aria-label={b.label}>
          <div className="h-full rounded-full" style={{ width: `${pct}%`, background: bar }} />
        </div>
      )}
      <div className="text-xs text-[var(--ink-3)]">
        {amount(b.used, b.unit)}
        {b.state !== "unlimited" && ` of ${amount(b.limit, b.unit)} · ${b.pct}%`}
      </div>
      {b.message && <div className="text-xs text-[var(--major-ink)]">{b.message}</div>}
    </div>
  );
}

function Breakdown({ title, rows }: { title: string; rows: UsageRow[] }) {
  return (
    <Card className="min-w-0">
      <CardHeader><CardTitle>{title}</CardTitle></CardHeader>
      <CardBody className="p-0">
        {rows.length === 0 ? (
          <p className="m-0 p-3 text-xs text-[var(--ink-3)]">No model calls in this period.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Calls</th>
                  <th>In</th>
                  <th>Out</th>
                  <th>Cache</th>
                  <th>Cost</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.name}>
                    <td className="whitespace-nowrap">{r.name || "-"}</td>
                    <td>{r.calls.toLocaleString()}</td>
                    <td>{r.input_tokens.toLocaleString()}</td>
                    <td>{r.output_tokens.toLocaleString()}</td>
                    <td>{(r.cache_read + r.cache_write).toLocaleString()}</td>
                    <td>${r.cost_usd.toFixed(4)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

/** Usage: today's budgets first (what refuses calls), then the period's days and breakdowns. */
export function UsagePage({ route }: { route: PilotRoute }) {
  const from = route.query.get("from") ?? "";
  const to = route.query.get("to") ?? "";
  const [draft, setDraft] = useState({ from, to });
  const params = new URLSearchParams();
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  const q = useQuery({
    queryKey: ["pilot", "usage", params.toString()],
    queryFn: () => api.get<UsageReport>(`/api/usage?${params}`),
    refetchInterval: 60_000,
  });
  function apply(e: FormEvent) {
    e.preventDefault();
    const p = new URLSearchParams(Object.entries(draft).filter(([, v]) => v));
    window.location.hash = `#usage${p.size ? `?${p}` : ""}`;
  }
  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!q.data) return <Skeleton className="h-64 w-full" />;
  const r = q.data;
  const exhausted = r.budgets.filter((b) => b.state === "exhausted");
  const total = r.daily.reduce((a, d) => ({ calls: a.calls + d.calls, tokens: a.tokens + d.tokens, cost: a.cost + d.cost_usd }), { calls: 0, tokens: 0, cost: 0 });
  return (
    <div className="virca-sections">
      {exhausted.length > 0 && (
        <ErrorNotice>
          {exhausted.map((b) => b.label).join(", ")}: exhausted today. Model calls that need it are refused ("{exhausted[0].message}")
          until 00:00 ({r.timezone}). Raise the limit in AI settings or wait for the reset.
        </ErrorNotice>
      )}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Today's budgets</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              {r.today}: settled calls plus calls in flight, counted as VPILOT counts them before each call. Warning from {r.warn_pct}%.
            </p>
          </div>
          <a href="#settings" className="text-xs text-[var(--accent)] hover:underline">Change limits</a>
        </CardHeader>
        <CardBody className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {r.budgets.map((b) => <BudgetMeter key={b.name} b={b} />)}
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Usage {r.from} – {r.to}</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              {total.calls.toLocaleString()} calls · {total.tokens.toLocaleString()} tokens · ${total.cost.toFixed(4)}
            </p>
          </div>
          <form onSubmit={apply} className="flex flex-wrap items-end gap-2" aria-label="Usage period">
            <div>
              <Label htmlFor="us-from">From</Label>
              <Input id="us-from" type="date" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="us-to">To</Label>
              <Input id="us-to" type="date" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
            </div>
            <Button type="submit" variant="primary">Show</Button>
          </form>
        </CardHeader>
        <CardBody className="grid gap-4 lg:grid-cols-2">
          {total.calls === 0 ? (
            <div className="lg:col-span-2"><EmptyState title="No model calls in this period" /></div>
          ) : (
            <>
              <ReportChart
                spec={{
                  v: 1, type: "bar", stack: true, title: "Tokens per day",
                  series: [
                    { id: "input", points: r.daily.map((d) => [d.day!.slice(5), d.input_tokens]) },
                    { id: "output", points: r.daily.map((d) => [d.day!.slice(5), d.output_tokens]) },
                    { id: "cache", points: r.daily.map((d) => [d.day!.slice(5), d.cache_read + d.cache_write]) },
                  ],
                }}
              />
              <ReportChart
                spec={{ v: 1, type: "bar", title: "Cost per day", unit: "$", series: [{ id: "cost", points: r.daily.map((d) => [d.day!.slice(5), d.cost_usd]) }] }}
              />
            </>
          )}
        </CardBody>
      </Card>
      <div className="grid gap-4 xl:grid-cols-3">
        <Breakdown title="By model" rows={r.by_model} />
        <Breakdown title="By kind" rows={r.by_consumer} />
        <Breakdown title="By requester" rows={r.by_requester} />
      </div>
    </div>
  );
}
