// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ArrowRight, CheckCircle2, Circle } from "lucide-react";
import type { ReactNode } from "react";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { api } from "../../api/client";
import { hostsQueryOptions } from "../../api/queries";
import type { OverviewResponse } from "../../api/types";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ago } from "../../lib/format";
import { isRouteAllowed, navigate, parseHash } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";
import { AiApproverLink, useAiApprover } from "../../components/ai/AiApproverLink";

function formatCpuPct(cpuSec: number, cores: number): string {
  if (!cores) return "—";
  const pct = (cpuSec / cores) * 100;
  if (pct > 0 && pct < 0.01) return "<0.01%";
  return `${pct.toFixed(pct > 0 && pct < 1 ? 2 : 1)}%`;
}

function libTone(state?: string): "ok" | "accent" | "warn" | "danger" | "neutral" {
  if (!state) return "neutral";
  if (state === "ok") return "ok";
  if (state === "syncing") return "accent";
  if (state === "mismatch" || state === "invalid") return "warn";
  return "danger";
}

function KpiCard({ href, children }: { href?: string; children: ReactNode }) {
  return (
    <Card className={href ? "min-w-0 transition-colors hover:border-[var(--line-strong)]" : "min-w-0"}>
      {href ? <a href={href} className="block h-full rounded-[inherit]">{children}</a> : children}
    </Card>
  );
}

export function OverviewPage({ me }: RoutePageProps) {
  const canView = me.permissions.includes("view");
  const query = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<OverviewResponse>("/api/overview"),
    enabled: canView,
  });
  // Only asked while AI is off (the banner mentions a paused AI approver).
  const aiApprover = useAiApprover(query.data?.ai_enabled === false);

  const hostsQuery = useQuery({
    ...hostsQueryOptions,
    enabled: canView,
    retry: false,
  });

  if (!canView) {
    return (
      <PageLayout archetype="dashboard">
        <EmptyState
          title="Limited overview access"
          description="Your current roles do not include the view permission. Open Account or Ask from the sidebar."
        />
      </PageLayout>
    );
  }

  if (query.isLoading) {
    return (
      <PageLayout archetype="dashboard" className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full rounded-[var(--r-lg)]" />
          ))}
        </div>
        <Skeleton className="h-64 w-full rounded-[var(--r-lg)]" />
      </PageLayout>
    );
  }

  if (query.isError || !query.data) {
    return (
      <PageLayout archetype="dashboard">
        <EmptyState
          title="Could not load overview"
          description={query.error instanceof Error ? query.error.message : "Unknown error"}
          action={<Button onClick={() => void query.refetch()}>Retry</Button>}
        />
      </PageLayout>
    );
  }

  const d = query.data;
  const hosts = hostsQuery.data ?? [];
  const allowed = (target: string) => isRouteAllowed(parseHash(target).view, me.permissions);
  const canOpenInbox = allowed("#decisions");
  const canOpenHosts = allowed("#hosts");
  const canInspect = canOpenHosts && me.permissions.includes("host.inspect");
  const canOpenRuns = allowed("#runs");
  const waitingTotal =
    d.waiting.approvals_for_me + (d.waiting.flow_reviews_for_me ?? 0) + d.waiting.deploy_requests_for_me + d.waiting.open_function_requests;
  const runs24hTotal = Object.values(d.runs_24h || {}).reduce((acc, n) => acc + n, 0) + (d.flow_runs_24h || 0);
  const runs24hFailed = d.runs_24h?.failed || 0;

  const checklist = [
    {
      done: d.hosts.active > 0,
      label: "Connect at least one host (vgent)",
      detail: `${d.hosts.active} active / ${d.hosts.total} total`,
      target: "#hosts",
    },
    {
      done: d.groups.total > 0,
      label: "Group hosts by OS and business (order-api-linux)",
      detail: `${d.groups.total} groups`,
      target: "#groups",
    },
    {
      done: d.functions.deployed > 0,
      label: "Deploy base and library add-ons with supervisor approval",
      detail: `${d.functions.deployed} deployed / ${d.functions.files} files`,
      target: "#functions",
    },
    {
      done: d.books > 0 || d.flows.total > 0,
      label: "Try os_check from base or nginx_check from an add-on",
      detail: `${d.books} books · ${d.flows.total} workflows`,
      target: "#books",
    },
    {
      done: d.people.ai_tokens > 0,
      label: "Connect an AI client via MCP token",
      detail: `${d.people.ai_tokens} live tokens`,
      target: "#help/start",
    },
    ...(canOpenPilot(me.permissions) ? [{
      done: d.ai_configured,
      label: "Let ActionBooks ask AI (optional)",
      detail: d.ai_configured ? "Configured" : "Open",
      target: pilotHref("#settings"),
    }] : []),
  ].filter(({ target }) => !target.startsWith("#") || allowed(target));

  return (
    <PageLayout archetype="dashboard" className="space-y-5" data-testid="overview-page">
      {d.ai_enabled === false && (
        <div role="alert" className="rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2 text-xs text-[var(--warn-ink)]">
          <strong>AI (LLM) is turned off in VIRCA.</strong> Ask requests, AI schedules, incident AI actions, AI chat and ai_ask in
          ActionBooks and ActionFlows are refused until an admin turns it on (MCP clients with a token keep working)
          {me.permissions.includes("vpilot.manage") ? <> in <a className="font-medium underline" href="#settings/vpilots">Settings → VPILOT instances</a></> : ""}.
          {(aiApprover?.tokens.filter((t) => t.enabled).length ?? 0) > 0 && (
            <span data-testid="overview-ai-approver-paused">
              {" "}{aiApprover!.tokens.filter((t) => t.enabled).length} AI approver(s) paused: their steps pass to the next approver (
              <AiApproverLink className="font-medium underline">AI approver settings</AiApproverLink>).
            </span>
          )}
        </div>
      )}
      {/* Typographic 4-KPI Strip (Prototype A + DS1-DS5) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiCard href={canOpenInbox ? "#decisions" : undefined}>
          <CardBody className="py-[14px]">
            <div className="text-xs font-medium text-[var(--ink-3)]">Waiting for you</div>
            <div
              className="mt-1.5 flex items-baseline gap-1.5 text-[28px] font-bold leading-none tracking-[-0.025em]"
              style={{ color: waitingTotal > 0 ? "var(--warn-ink)" : "var(--ink-1)" }}
              data-testid="kpi-waiting"
            >
              {waitingTotal}
            </div>
            <div className="mt-2 text-xs text-[var(--ink-3)]">
              {d.waiting.approvals_for_me} approvals · {d.waiting.flow_reviews_for_me ?? 0} flow reviews · {d.waiting.deploy_requests_for_me} deploys ·{" "}
              {d.waiting.open_function_requests} requests
            </div>
          </CardBody>
        </KpiCard>

        <KpiCard href={canOpenHosts ? "#hosts" : undefined}>
          <CardBody className="py-[14px]">
            <div className="text-xs font-medium text-[var(--ink-3)]">Active Hosts</div>
            <div
              className="mt-1.5 flex items-baseline gap-1.5 text-[28px] font-bold leading-none tracking-[-0.025em] text-[var(--ink-1)]"
              data-testid="kpi-hosts"
            >
              {d.hosts.active}
              <span className="text-[15px] tracking-normal font-medium text-[var(--ink-3)]"> / {d.hosts.total}</span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-[var(--ink-3)]">
              {d.hosts.pending > 0 ? (
                <span className="font-medium text-[var(--warn-ink)]">{d.hosts.pending} pending accept</span>
              ) : (
                <span>{d.hosts.accepted} accepted</span>
              )}
              {d.hosts.lib_issues > 0 && (
                <span className="font-medium text-[var(--major-ink)]">· {d.hosts.lib_issues} lib issues</span>
              )}
            </div>
          </CardBody>
        </KpiCard>

        <KpiCard href={canOpenRuns ? "#runs" : undefined}>
          <CardBody className="py-[14px]">
            <div className="text-xs font-medium text-[var(--ink-3)]">Runs (24h)</div>
            <div
              className="mt-1.5 flex items-baseline gap-1.5 text-[28px] font-bold leading-none tracking-[-0.025em] text-[var(--ink-1)]"
              data-testid="kpi-runs"
            >
              {runs24hTotal}
            </div>
            <div className="mt-2 text-xs text-[var(--ink-3)]">
              Approval-free max: <span className="font-medium text-[var(--ink-2)]">{d.approval_free_max}</span>
              {runs24hFailed > 0 && (
                <span className="ml-1.5 font-medium text-[var(--major-ink)]">· {runs24hFailed} failed</span>
              )}
            </div>
          </CardBody>
        </KpiCard>

        <KpiCard href={allowed("#functions") ? "#functions" : undefined}>
          <CardBody className="py-[14px]">
            <div className="text-xs font-medium text-[var(--ink-3)]">Approved Library</div>
            <div
              className="mt-1.5 flex items-baseline gap-1.5 text-[28px] font-bold leading-none tracking-[-0.025em] text-[var(--ink-1)]"
              data-testid="kpi-automation"
            >
              {d.functions.deployed}
              <span className="text-[15px] tracking-normal font-medium text-[var(--ink-3)]"> deployed</span>
            </div>
            <div className="mt-2 text-xs text-[var(--ink-3)]">
              {d.books} books · {d.flows.total} workflows · {d.functions.files} files
            </div>
          </CardBody>
        </KpiCard>
      </div>

      {/* Primary Fleet Hosts Table Card (Prototype A Fleet Overview) */}
      <Card data-testid="overview-fleet-card">
        <CardHeader>
          <div className="flex items-center gap-2.5 flex-wrap">
            <CardTitle>Fleet Hosts</CardTitle>
            <Badge tone="ok">{d.hosts.active} active</Badge>
            {d.hosts.pending > 0 && <Badge tone="warn">{d.hosts.pending} pending accept</Badge>}
            {d.hosts.lib_issues > 0 && <Badge tone="danger">{d.hosts.lib_issues} lib issues</Badge>}
          </div>
          {canOpenHosts && (
            <Button variant="ghost" size="sm" onClick={() => navigate("#hosts")}>
              Manage hosts <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )}
        </CardHeader>
        <CardBody className="p-0">
          {hostsQuery.isError ? (
            <ErrorNotice className="m-4" onRetry={() => void hostsQuery.refetch()}>
              Could not load hosts: {hostsQuery.error instanceof Error ? hostsQuery.error.message : "unknown error"}
            </ErrorNotice>
          ) : hosts.length === 0 ? (
            <div className="px-6 py-8 text-center text-xs text-[var(--ink-3)]">
              {hostsQuery.isLoading
                ? "Loading connected hosts..."
                : "No hosts connected yet. Start vgent to register a host with vserv."}
            </div>
          ) : (
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Fleet hosts">
              <table className="virca-table table-fixed min-w-[54rem]">
                <colgroup>
                  <col className="w-[23%]" />
                  <col className="w-28" />
                  <col className="w-[13%]" />
                  <col />
                  <col className="w-24" />
                  <col className="w-32" />
                  <col className="w-28" />
                </colgroup>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Status</th>
                    <th>OS</th>
                    <th>Group / Tags</th>
                    <th>CPU</th>
                    <th>Library</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody className="whitespace-nowrap">
                  {hosts.slice(0, 8).map((h) => {
                    const href = canInspect ? `#hosts/inspect/${encodeURIComponent(h.virca_id)}` : undefined;
                    const os = [h.os_name || h.os_type, h.os_arch].filter(Boolean).join(" / ") || "—";
                    const state = h.state === "pending" ? "pending" : h.active ? "active" : h.state || "inactive";
                    return (
                      <tr
                        key={h.virca_id}
                        className={href ? "cursor-pointer" : undefined}
                        onClick={href ? (event) => { if (!(event.target as Element).closest("a")) navigate(href); } : undefined}
                      >
                        <td>
                          <a href={href} title={h.hostname} className="block truncate font-semibold [&[href]]:hover:underline">
                            {h.hostname || "unknown"}
                          </a>
                          <div title={h.virca_id} className="truncate font-mono text-xs text-[var(--ink-3)]">{h.virca_id}</div>
                        </td>
                        <td><StatePill state={state} /></td>
                        <td className="text-[var(--ink-2)]">
                          <div title={os} className="truncate">{os}</div>
                        </td>
                        <td>
                          <div className="flex flex-wrap items-center gap-1">
                            {h.action_group ? (
                              <Badge tone="neutral" className="max-w-full">
                                <span title={h.action_group} className="truncate">{h.action_group}</span>
                              </Badge>
                            ) : (
                              <span className="text-xs text-[var(--ink-3)]">ungrouped</span>
                            )}
                            {!!h.tags?.length && (
                              <div className="flex min-w-0 gap-1">
                                {h.tags.slice(0, 3).map((tag) => (
                                  <Badge key={tag} tone="accent" className="min-w-0">
                                    <span title={tag} className="truncate">{tag}</span>
                                  </Badge>
                                ))}
                              </div>
                            )}
                          </div>
                        </td>
                        <td className="text-[var(--ink-2)]">{formatCpuPct(h.system_cpu, h.cores)}</td>
                        <td><Badge tone={libTone(h.lib_state)}>{h.lib_state || "—"}</Badge></td>
                        <td className="text-xs text-[var(--ink-3)]">{h.last_seen_ms ? ago(h.last_seen_ms) : "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Secondary Row: Recent Runs + Getting Started */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
        <Card className="h-full min-w-0 lg:col-span-3">
          <CardHeader>
            <CardTitle>Recent Runs</CardTitle>
            {canOpenRuns && (
              <Button variant="ghost" size="sm" onClick={() => navigate("#runs")}>
                View all <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            )}
          </CardHeader>
          <CardBody className="p-0">
            {d.recent_runs.length === 0 ? (
              <div className="p-6 text-center text-xs text-[var(--ink-3)]">
                No executions yet. Run a Host Book or Workflow to see activity here.
              </div>
            ) : (
              <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Recent runs">
                <table className="virca-table table-fixed min-w-[34rem]">
                  <colgroup>
                    <col className="w-[20%]" />
                    <col />
                    <col className="w-[9rem]" />
                    <col className="w-[19%]" />
                    <col className="w-[6.5rem]" />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Book</th>
                      <th>Host</th>
                      <th>Status</th>
                      <th>Requester</th>
                      <th>When</th>
                    </tr>
                  </thead>
                  <tbody className="whitespace-nowrap">
                    {d.recent_runs.map((r) => {
                      const href = canOpenRuns ? `#runs/exec/${encodeURIComponent(r.br_exid)}` : undefined;
                      return (
                        <tr
                          key={r.br_exid}
                          className={href ? "cursor-pointer" : undefined}
                          onClick={href ? (event) => { if (!(event.target as Element).closest("a")) navigate(href); } : undefined}
                        >
                          <td className="font-mono font-semibold text-[var(--accent-ink)]">
                            <a href={href} title={r.book} className="block truncate [&[href]]:hover:underline">{r.book}</a>
                          </td>
                          <td className="font-mono text-[var(--ink-1)]">
                            <div title={r.hostname} className="truncate">{r.hostname}</div>
                          </td>
                          <td><StatePill state={r.status} /></td>
                          <td className="text-[var(--ink-2)]">
                            <div title={r.requester} className="truncate">{r.requester}</div>
                          </td>
                          <td className="text-xs text-[var(--ink-3)]">{ago(r.created_ms)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CardBody>
        </Card>

        <Card className="h-full min-w-0 lg:col-span-2" role="region" aria-label="Getting Started">
          <CardHeader>
            <CardTitle>Getting Started</CardTitle>
            <Button variant="ghost" size="sm" onClick={() => navigate("#help/start")}>
              Guide <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </CardHeader>
          <CardBody className="divide-y divide-[var(--line-subtle)] py-1">
            {checklist.map((item) => (
              <button
                key={item.label}
                type="button"
                onClick={() => (item.target.startsWith("#") ? navigate(item.target) : window.open(item.target, PILOT_WINDOW))}
                className="w-full flex items-center justify-between gap-3 py-2.5 text-left hover:bg-[var(--bg-hover)] cursor-pointer"
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <span className="sr-only">{item.done ? "Completed" : "To do"}</span>
                  {item.done ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-[var(--ok)]" />
                  ) : (
                    <Circle className="h-4 w-4 shrink-0 text-[var(--ink-3)]" />
                  )}
                  <span className="text-sm font-medium text-[var(--ink-1)]">{item.label}</span>
                </span>
                <span className="text-xs text-[var(--ink-3)] whitespace-nowrap">{item.detail}</span>
              </button>
            ))}
          </CardBody>
        </Card>
      </div>
    </PageLayout>
  );
}
