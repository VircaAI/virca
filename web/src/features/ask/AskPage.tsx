// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Send } from "lucide-react";
import { type FormEvent, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { AskDetailPage, AskWaitingIndicator, type AskItem } from "./AskDetailPage";

import { DailyBudget, type DailyBudgetStatus } from "./DailyBudget";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";

export interface AskRunnerStatus {
  budget?: DailyBudgetStatus;
  provider: string;
  model: string;
  llm_configured: boolean;
  configured: boolean;
  disabled?: boolean;
  error?: string | null;
  max: number;
  running: number;
}

export interface AskListResponse {
  items: AskItem[];
  runner?: AskRunnerStatus;
}

const STATUS_FILTERS: ReadonlyArray<readonly [string, string]> = [
  ["new,claimed,waiting", "Open"],
  ["done", "Done"],
  ["failed,rejected", "Failed / rejected"],
  ["", "All"],
];

export function AskPage({ me, route }: RoutePageProps) {
  if (route.segments[0]) {
    return <AskDetailPage me={me} askId={route.segments[0]} />;
  }
  return <PageLayout archetype="fluid"><AskListView me={me} /></PageLayout>;
}

function AskListView({ me }: Pick<RoutePageProps, "me">) {
  const canConfigure = canOpenPilot(me.permissions);
  const settings = canConfigure
    ? <a className="text-[var(--accent)] hover:underline" href={pilotHref("#settings")} target={PILOT_WINDOW}>VPILOT console → AI settings</a>
    : "VPILOT console → AI settings";
  const canSwitch = me.permissions.includes("vpilot.manage");
  const qc = useQueryClient();
  const toast = useToast();

  const [statusFilter, setStatusFilter] = useState("new,claimed,waiting");
  const [askText, setAskText] = useState("");
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);

  const listQ = useQuery({
    queryKey: ["ask", "list", statusFilter],
    queryFn: () =>
      api.get<AskListResponse>(`/api/ask?status=${encodeURIComponent(statusFilter)}`),
    refetchInterval: 10_000,
  });

  const items = listQ.data?.items ?? [];
  const runner = listQ.data?.runner;

  const blocked = runner?.disabled || (runner?.configured && runner.budget?.exhausted);
  // With AI off the banner says why; the same refusal is not repeated under the box.
  const shownErr = runner?.disabled && submitErr?.startsWith("ai disabled") ? null : submitErr;

  async function handleSubmit(ev: FormEvent) {
    ev.preventDefault();
    const text = askText.trim();
    if (!text || blocked || submitBusy) return;
    setSubmitBusy(true);
    setSubmitErr(null);
    try {
      const res = await api.post<{ id: number }>("/api/ask", { text });
      setAskText("");
      toast.push(`Created Ask #${res.id}`, "ok");
      await qc.invalidateQueries({ queryKey: ["ask"] });
      navigate(`ask/${res.id}`);
    } catch (e) {
      setSubmitErr(e instanceof Error ? e.message : "Failed to submit request");
    } finally {
      setSubmitBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="text-base">Ask</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            Requests from Slack (<span className="font-mono">/virca ask</span>),{" "}
            {me.permissions.includes("settings.manage") && me.permissions.includes("ask.manage") ? (
              <button
                type="button"
                className="text-[var(--accent)] hover:underline cursor-pointer"
                onClick={() => navigate("settings/ask")}
              >
                Webhook - Ask
              </button>
            ) : "Webhook - Ask"}
            , or the box below. A VPILOT handles each one with your permissions, level and approver chain; decisions still
            go to people. Monitoring alerts go to{" "}
            {me.permissions.includes("incident.view") ? (
              <button
                type="button"
                className="text-[var(--accent)] hover:underline cursor-pointer"
                onClick={() => navigate("incidents")}
              >
                Incidents
              </button>
            ) : "Incidents"}
            .
          </p>
        </div>
      </CardHeader>

      <CardBody className="virca-sections">
        {runner && (
          <div className="virca-form flex flex-wrap items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 px-3 py-2 text-xs">
            {runner.disabled ? (
              <>
                <Badge tone="danger">AI (LLM) off</Badge>
                <span>
                  New requests are refused; MCP clients with a token are not affected.{" "}
                  {canSwitch ? (
                    <>Turn AI on in <a className="text-[var(--accent)] hover:underline" href="#settings/vpilots">Settings → VPILOT instances</a>.</>
                  ) : (
                    <>Ask an admin to turn AI on (Settings → VPILOT instances).</>
                  )}
                </span>
              </>
            ) : !runner.configured ? (
              <>
                <Badge tone="danger">AI API not configured</Badge>
                <span>New requests are refused. Add an AI profile in {settings}.</span>
              </>
            ) : (
              <>
                {blocked ? (
                  <Badge tone="warn">AI · submissions paused</Badge>
                ) : (
                  <Badge tone="ok">AI on</Badge>
                )}
                <span>{runner.provider} / {runner.model}</span>
              </>
            )}
            <span>{runner.running} running{runner.configured && ` · up to ${runner.max} at once`}</span>
            {runner.configured && runner.budget && (
              <div className="basis-full border-t border-[var(--border-default)] pt-1">
                <DailyBudget budget={runner.budget} canConfigure={canConfigure} />
              </div>
            )}
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} className="virca-form flex flex-col sm:flex-row items-stretch sm:items-start gap-2">
          <Textarea
            aria-label="New ask request"
            rows={2}
            value={askText}
            onChange={(e) => setAskText(e.target.value)}
            placeholder="What do you need? e.g. Check disk usage on the web hosts and tell me which are over 80%"
            className="flex-1 font-sans text-sm"
          />
          <Button type="submit" variant="primary" disabled={submitBusy || blocked || !askText.trim()}>
            <Send className="h-3.5 w-3.5" />
            {submitBusy ? "Sending..." : "Ask"}
          </Button>
        </form>

        <FieldError message={shownErr || (listQ.error instanceof Error ? listQ.error.message : null)} />

        <div className="flex flex-wrap items-center gap-1.5">
          {STATUS_FILTERS.map(([val, label]) => (
            <Button
              key={val || "all"}
              size="sm"
              variant={statusFilter === val ? "primary" : "secondary"}
              onClick={() => setStatusFilter(val)}
            >
              {label}
            </Button>
          ))}
        </div>

        {listQ.isLoading ? (
          <div className="space-y-2">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : items.length === 0 ? (
          <EmptyState title="No requests" description="Nothing in this filter yet." />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Request</th>
                  <th>From</th>
                  <th>Status</th>
                  <th>Asked</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td className="whitespace-nowrap">
                      <button
                        type="button"
                        className="font-semibold text-[var(--accent)] hover:underline cursor-pointer"
                        onClick={() => navigate(`ask/${item.id}`)}
                      >
                        #{item.id}
                      </button>
                    </td>
                    <td className="max-w-lg">
                      <div className="text-sm text-[var(--text-primary)]">
                        {item.text.length > 140 ? `${item.text.slice(0, 140)}…` : item.text}
                        {item.count > 1 && (
                          <Badge tone="neutral" className="ml-1.5">
                            ×{item.count}
                          </Badge>
                        )}
                      </div>
                      {item.result && (
                        <div className="mt-0.5 text-xs text-[var(--text-muted)]">
                          {item.result.length > 160 ? `${item.result.slice(0, 160)}…` : item.result}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="text-xs font-medium text-[var(--text-primary)]">{item.requester}</div>
                      <div className="text-[11px] text-[var(--text-muted)]">{item.source}</div>
                    </td>
                    <td>
                      <StatePill state={item.status} />
                      <AskWaitingIndicator item={item} />
                    </td>
                    <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{ago(item.created_ms)}</td>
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
