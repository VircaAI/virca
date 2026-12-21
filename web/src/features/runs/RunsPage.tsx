// SPDX-License-Identifier: AGPL-3.0-only

import { keepPreviousData, skipToken, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, EmptyState } from "../../components/ui/Card";
import { Input, Label, FieldError } from "../../components/ui/Input";
import { Tabs, TabContent } from "../../components/ui/Tabs";
import type { RoutePageProps } from "../../router/routes";
import { ExecDetailPage, type ExecutionRecord } from "./ExecDetailPage";
import { FlowRunDetailPage, type FlowRunRecord } from "./FlowRunDetailPage";
import { RunsTable, type Alive } from "./RunSignals";
import { NumberPager } from "./NumberPager";

interface Page {
  page: number;
  size: number;
  total: number;
}
interface Books extends Page {
  executions: ExecutionRecord[];
  alive: Record<string, Alive>;
}
interface Flows extends Page {
  runs: FlowRunRecord[];
}
interface Filters {
  tab: "exec" | "flow";
  exec: number;
  flow: number;
  from: string;
  to: string;
}

function midnight(date: string, add = 0) {
  if (!date) return 0;
  const d = new Date(date + "T00:00:00");
  return d.setDate(d.getDate() + add);
}
function localDay(offset: number) {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-");
}
export function RunsPage({ me, route }: RoutePageProps) {
  if (!me.permissions.includes("view")) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  const [kind, id] = route.segments;
  if (kind === "exec" && id) return <ExecDetailPage key={id} me={me} br_exid={id} />;
  if (kind === "flow" && id) return <FlowRunDetailPage key={id} me={me} fw_exid={id} />;
  return <PageLayout archetype="fluid"><RunList /></PageLayout>;
}
const filtersKey = ["run-list-filters"];
const initialFilters: Filters = { tab: "exec", exec: 0, flow: 0, from: "", to: "" };
function RunList() {
  const client = useQueryClient();
  // Retain list navigation when opening a run and returning to the list.
  const { data: filters = initialFilters } = useQuery<Filters>({
    queryKey: filtersKey,
    queryFn: skipToken,
    gcTime: Infinity,
  });
  const [editing, setEditing] = useState(false);
  function update(change: Partial<Filters>) {
    const next = { ...filters, ...change };
    client.setQueryData(filtersKey, next);
  }
  function range(from: string, to: string) {
    update({ from, to, exec: 0, flow: 0 });
  }
  const { from, to, tab } = filters;
  function options<T>(kind: "exec" | "flow", path: string) {
    const page = tab === kind ? filters[kind] : 0;
    const url = `/api/${path}?page=${page}&size=${tab === kind ? 50 : 1}&from_ms=${midnight(from)}&to_ms=${midnight(to, 1)}`;
    return {
      queryKey: ["runs", url],
      queryFn: () => api.get<T>(url),
      enabled: !editing,
      placeholderData: editing ? keepPreviousData : undefined,
      // The open tab follows live runs; the other tab only feeds its count badge.
      refetchInterval: tab === kind ? 3000 : 60_000,
    };
  }
  const books = useQuery(options<Books>("exec", "executions"));
  const flows = useQuery(options<Flows>("flow", "flow-runs"));
  const current = tab === "exec" ? books : flows;
  const data = current.data;
  return (
    <Card>
      <CardBody className="space-y-4">
        <div className="flex justify-end gap-3 text-xs">
          <a className="text-[var(--accent)]" href="#settings/lines">Approval lines</a>
          <a className="text-[var(--accent)]" href="#settings/limits">Action log limits</a>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          {(["From", "To"] as const).map((label) => (
            <div key={label}>
              <Label htmlFor={label}>{label}</Label>
              <Input
                id={label}
                type="date"
                value={label === "From" ? from : to}
                onFocus={() => setEditing(true)}
                onBlur={() => setEditing(false)}
                onChange={(e) => (label === "From" ? range(e.target.value, to) : range(from, e.target.value))}
              />
            </div>
          ))}
          {[1, 7, 30].map((days) => (
            <Button key={days} onClick={() => range(localDay(1 - days), localDay(0))}>
              {days === 1 ? "Today" : `${days} days`}
            </Button>
          ))}
          <Button onClick={() => range("", "")}>All</Button>
          <span className="text-xs text-[var(--ink-2)] py-2">
            {from || to
              ? `Runs started ${from ? "from " + from + " " : ""}${to ? "to " + to : "until now"}`
              : "All runs"}
          </span>
        </div>
        <Tabs
          value={tab}
          onValueChange={(value) => update({ tab: value === "flow" ? "flow" : "exec" })}
          items={[
            { value: "exec", label: "Host book runs", badge: books.data?.total.toLocaleString() },
            { value: "flow", label: "Workflow runs", badge: flows.data?.total.toLocaleString() },
          ]}
        >
          <FieldError message={books.error?.message || flows.error?.message} />
          <TabContent value={tab} className="space-y-3 mt-3">
            {current.isLoading && "Loading…"}
            {data && (
              <>
                <NumberPager
                  page={data.page}
                  pages={Math.ceil(data.total / data.size)}
                  total={data.total}
                  onChange={(page) => update({ [tab]: page })}
                />
                {"executions" in data ? (
                  <RunsTable rows={data.executions} alive={data.alive} />
                ) : (
                  <RunsTable rows={data.runs} flows />
                )}
              </>
            )}
          </TabContent>
        </Tabs>
      </CardBody>
    </Card>
  );
}
