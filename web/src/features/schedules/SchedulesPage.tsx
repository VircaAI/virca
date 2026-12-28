// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Input } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import {
  AskReference,
  RunnerWarning,
  useRunnerWarning,
  ScheduleRunAsPill,
  ScheduleDetailPage,
  ScheduleStatusPill,
  ScheduleWhat,
  type ScheduleRecord,
} from "./ScheduleDetailPage";
import { ScheduleEditorPage } from "./ScheduleEditorPage";

export interface SchedulesListResponse {
  schedules: ScheduleRecord[];
  min_gap_min?: number;
}

export function SchedulesPage({ me, route }: RoutePageProps) {
  if (route.segments[0] === "new") {
    return <ScheduleEditorPage me={me} scheduleId={null} />;
  }
  if (route.segments[0] && route.segments[1] === "edit") {
    return <ScheduleEditorPage me={me} scheduleId={route.segments[0]} />;
  }
  if (route.segments[0]) {
    return <ScheduleDetailPage key={route.segments[0]} me={me} scheduleId={route.segments[0]} />;
  }
  return <PageLayout archetype="fluid"><SchedulesListView me={me} /></PageLayout>;
}

function SchedulesListView({ me }: { me: RoutePageProps["me"] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canView = me.permissions.includes("view");
  const canManage = me.permissions.includes("schedule.manage");

  const [search, setSearch] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const listQ = useQuery({
    queryKey: ["schedules"],
    queryFn: () => api.get<SchedulesListResponse>("/api/schedules"),
    enabled: canView,
  });

  const schedules = listQ.data?.schedules ?? [];
  const warning = useRunnerWarning(canView && schedules.some((x) => x.kind === "ask"));
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return schedules;
    return schedules.filter((x) =>
      `${x.name} ${x.target} ${x.group} ${x.cron} ${x.purpose}`.toLowerCase().includes(q),
    );
  }, [schedules, search]);

  async function handleToggle(x: ScheduleRecord, nextEnabled: boolean) {
    setBusyId(x.id);
    setActionErr(null);
    try {
      const action = nextEnabled ? "enable" : "disable";
      await api.post(`/api/schedules/${encodeURIComponent(x.id)}/${action}`);
      toast.push(nextEnabled ? `Enabled ${x.name}` : `Disabled ${x.name}`, "ok");
      await qc.invalidateQueries({ queryKey: ["schedules"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to toggle schedule");
    } finally {
      setBusyId(null);
    }
  }

  if (!canView) {
    return <EmptyState title="Access denied" description="You need the view permission to view schedules." />;
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div>
          <CardTitle className="text-base">Schedules</CardTitle>
          <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
            Schedules run ActionBooks, ActionFlows or Ask requests on server local time, each in the name of its Run as:
            within its level they run, above it they are refused.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-56">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <Input
              aria-label="Filter schedules"
              placeholder="Filter schedules..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
          {canManage && (
            <Button variant="primary" size="sm" onClick={() => navigate("schedules/new")}>
              <Plus className="h-3.5 w-3.5" />
              New schedule
            </Button>
          )}
        </div>
      </CardHeader>

      <CardBody className="space-y-3">
        <FieldError message={actionErr || (listQ.error instanceof Error ? listQ.error.message : null)} />

        {listQ.isLoading ? (
          <div className="space-y-2">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No schedules"
            description={
              schedules.length === 0
                ? "Schedule an ActionBook or ActionFlow here. AI schedules run Ask requests. Their fields are read-only in this editor."
                : "No schedules match your filter."
            }
            action={
              canManage && schedules.length === 0 ? (
                <Button variant="primary" size="sm" onClick={() => navigate("schedules/new")}>
                  <Plus className="h-3.5 w-3.5" />
                  New schedule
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
                  <th>Runs</th>
                  <th>When</th>
                  <th>Next</th>
                  <th>Severity</th>
                  <th>Run as</th>
                  <th>Last</th>
                  <th>On</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((x) => (
                  <tr key={x.id}>
                    <td>
                      <button
                        type="button"
                        className="font-medium text-[var(--accent)] hover:underline cursor-pointer text-left"
                        onClick={() => navigate(`schedules/${encodeURIComponent(x.id)}`)}
                      >
                        {x.name}
                      </button>
                      {x.problem && <div className="mt-0.5 text-xs text-[var(--danger)]">{x.problem}</div>}
                    </td>
                    <td>
                      <ScheduleWhat schedule={x} />
                    </td>
                    <td className="text-xs font-mono whitespace-nowrap">{x.cron}</td>
                    <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                      {x.enabled && x.next_fire_ms ? when(x.next_fire_ms) : "—"}
                      {x.kind === "ask" && x.enabled && <RunnerWarning reason={warning(x)} me={me} />}
                    </td>
                    <td>{x.severity ? <SeverityPill severity={x.severity} /> : "—"}</td>
                    <td>
                      <ScheduleRunAsPill schedule={x} />
                    </td>
                    <td>
                      <ScheduleStatusPill isAsk={x.kind === "ask"} status={x.last_status} />
                      {x.kind === "ask" && <div className="text-xs"><AskReference me={me} value={x.last_ref} /></div>}
                      {x.last_fire_ms ? (
                        <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">{when(x.last_fire_ms)}</div>
                      ) : null}
                    </td>
                    <td>
                      {canManage ? (
                        <input
                          type="checkbox"
                          aria-label={`Enable ${x.name}`}
                          checked={x.enabled}
                          disabled={busyId === x.id}
                          onChange={(e) => void handleToggle(x, e.target.checked)}
                          className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                        />
                      ) : (
                        <span className="text-xs text-[var(--text-muted)]">{x.enabled ? "on" : "off"}</span>
                      )}
                    </td>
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
