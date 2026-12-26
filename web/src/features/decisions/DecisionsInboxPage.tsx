// SPDX-License-Identifier: AGPL-3.0-only

import { aiApproverText } from "./AiApproverLabel";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { QueueItem, SplitInboxLayout } from "@virca/ui/components";
import { Layers, Plus, RefreshCw, Search } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Input } from "../../components/ui/Input";
import { ago, cn } from "../../lib/format";
import type { ParsedRoute } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import { ApprovalDetailPane, type ApprovalRecord } from "./ApprovalDetailPane";
import { DeployActions } from "./DeployActions";
import { DeployDetailPane, type DeployRequestSummary } from "./DeployDetailPane";
import { FunctionRequestPane, type FunctionRequestSummary, NewFunctionRequestDialog } from "./FunctionRequestPane";
import { ProposalDetailPane, type ProposalRecord } from "./ProposalDetailPane";
import { AiActionPane, type AiActionApproval } from "./AiActionPane";
import { FlowReviewPane, type FlowReviewStep } from "./FlowReviewPane";

export type DecisionKind = "approval" | "flow_review" | "deploy" | "function_request" | "proposal" | "ai_action";
export type DecisionFilter = "all" | DecisionKind;
export type StatusScope = "pending" | "all" | "mine";

export interface DecisionItem {
  key: string;
  kind: DecisionKind;
  id: string;
  title: string;
  subtitle: string;
  status: string;
  severity?: string;
  requester: string;
  created_ms: number;
  isPending: boolean;
  canDecide: boolean;
  bundle?: string;
  raw: ApprovalRecord | FlowReviewStep | DeployRequestSummary | FunctionRequestSummary | ProposalRecord | AiActionApproval;
}

export interface DeepLinkTarget {
  kind?: DecisionKind;
  id?: string;
  filter?: DecisionFilter;
}

export function resolveDecisionDeepLink(route: ParsedRoute): DeepLinkTarget | null {
  const ov = route.originalView;
  const os = route.originalSegments;
  const segs = route.segments;

  if (ov === "approvals") {
    if (os[0] === "review") return os[1] ? { kind: "flow_review", id: os[1] } : { filter: "flow_review" };
    return os[0] ? { kind: "approval", id: os[0] } : null;
  }
  if (ov === "requests") {
    if (os[0] === "deploy" && os[1]) return { kind: "deploy", id: os[1] };
    if (os[0] === "function" && os[1]) return { kind: "function_request", id: os[1] };
    if (os[0] === "deploy") return { filter: "deploy" };
    if (os[0] === "function") return { filter: "function_request" };
    return null;
  }
  if (ov === "settings" && os[0] === "proposals") {
    return os[1] ? { kind: "proposal", id: os[1], filter: "proposal" } : { filter: "proposal" };
  }
  if (route.view === "decisions" && segs.length > 0) {
    if ((segs[0] === "approval" || segs[0] === "approvals") && segs[1]) {
      return { kind: "approval", id: segs[1] };
    }
    if (segs[0] === "deploy" && segs[1]) {
      return { kind: "deploy", id: segs[1] };
    }
    if (segs[0] === "requests" && segs[1] === "deploy" && segs[2]) {
      return { kind: "deploy", id: segs[2] };
    }
    if ((segs[0] === "function" || segs[0] === "function_request") && segs[1]) {
      return { kind: "function_request", id: segs[1] };
    }
    if (segs[0] === "requests" && segs[1] === "function" && segs[2]) {
      return { kind: "function_request", id: segs[2] };
    }
    if ((segs[0] === "proposal" || segs[0] === "proposals") && segs[1]) {
      return { kind: "proposal", id: segs[1] };
    }
    if (segs[0] === "proposals") {
      return { filter: "proposal" };
    }
  }
  return null;
}

export function normalizeDecisionItems(input: {
  approvals?: ApprovalRecord[];
  deploys?: DeployRequestSummary[];
  functionRequests?: FunctionRequestSummary[];
  proposals?: ProposalRecord[];
  aiActions?: AiActionApproval[];
  flowReviews?: FlowReviewStep[];
}): DecisionItem[] {
  const items: DecisionItem[] = [];

  for (const r of input.flowReviews ?? []) {
    items.push({
      key: `flow_review:${r.id}`,
      kind: "flow_review",
      id: r.id,
      title: `Review ${r.name} v${r.version}`,
      subtitle: `ActionFlow review · waiting for ${r.assignees.join(", ") || "-"}${r.assignees.some((x) => x.startsWith("mcp:")) ? " · a token reviews only when used over MCP" : ""}`,
      status: r.status,
      severity: r.max_function_severity,
      requester: r.author,
      created_ms: r.created_ms,
      isPending: r.status === "pending",
      canDecide: Boolean(r.can_decide),
      raw: r,
    });
  }

  for (const a of input.aiActions ?? []) {
    items.push({
      key: `ai_action:${a.id}`,
      kind: "ai_action",
      id: String(a.id),
      title: a.kind === "flow" ? `Flow ${a.subject} of ${a.rule}` : `AI action of ${a.rule}`,
      subtitle: `as ${a.run_as} · up to ${a.run_max}`,
      status: a.status,
      severity: a.run_max,
      requester: a.requested_by,
      created_ms: a.requested_ms,
      isPending: a.status === "pending",
      canDecide: Boolean(a.can_decide),
      raw: a,
    });
  }

  for (const a of input.approvals ?? []) {
    const isPending = a.status === "pending";
    items.push({
      key: `approval:${a.id}`,
      kind: "approval",
      id: a.id,
      title: `${a.name} v${a.version}`,
      subtitle: `${a.kind === "flow" ? "ActionFlow" : "ActionBook"}${a.host ? ` · ${a.host}` : ""}${aiApproverText(a.ai_approver) ? ` · ${aiApproverText(a.ai_approver)}` : ""}`,
      status: a.status,
      severity: a.severity,
      requester: a.requester,
      created_ms: a.created_ms,
      isPending,
      canDecide: Boolean(a.can_decide),
      raw: a,
    });
  }

  for (const d of input.deploys ?? []) {
    const isPending = d.status === "pending";
    items.push({
      key: `deploy:${d.id}`,
      kind: "deploy",
      id: d.id,
      title: `${d.os}/${d.name} v${d.version}`,
      subtitle: `→ ${d.action_group}${d.bundle ? ` · bundle ${d.bundle}` : ""}`,
      status: d.status,
      severity: d.severity,
      requester: d.requester,
      created_ms: d.created_ms,
      isPending,
      canDecide: Boolean(d.can_decide),
      bundle: d.bundle || undefined,
      raw: d,
    });
  }

  for (const f of input.functionRequests ?? []) {
    const isPending = f.status === "open" || f.status === "claimed";
    items.push({
      key: `function_request:${f.id}`,
      kind: "function_request",
      id: f.id,
      title: f.title,
      subtitle: `${f.os} · ${f.needs?.length ?? 0} need(s)${f.claimed_by ? ` · claimed by ${f.claimed_by}` : ""}`,
      status: f.status,
      severity: f.severity,
      requester: f.created_by,
      created_ms: f.created_ms,
      isPending,
      canDecide: isPending,
      raw: f,
    });
  }

  for (const p of input.proposals ?? []) {
    const isPending = p.status === "pending";
    items.push({
      key: `proposal:${p.id}`,
      kind: "proposal",
      id: String(p.id),
      title: p.summary,
      subtitle: `${p.kind} · needs ${p.needs}`,
      status: p.status,
      requester: p.created_by,
      created_ms: p.created_ms,
      isPending,
      canDecide: Boolean(p.can_decide),
      raw: p,
    });
  }

  items.sort((a, b) => {
    if (a.isPending !== b.isPending) return a.isPending ? -1 : 1;
    if (a.canDecide !== b.canDecide) return a.canDecide ? -1 : 1;
    return b.created_ms - a.created_ms;
  });

  return items;
}

export function filterDecisionItems(
  items: DecisionItem[],
  filter: DecisionFilter,
  statusScope: StatusScope,
  search: string,
): DecisionItem[] {
  const q = search.trim().toLowerCase();
  return items.filter((item) => {
    if (filter !== "all" && item.kind !== filter) return false;
    if (statusScope === "pending" && !item.isPending) return false;
    if (q) {
      const hay = `${item.title} ${item.subtitle} ${item.requester} ${item.status} ${item.id}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

const KIND_LABELS: Record<DecisionKind, string> = {
  approval: "Run",
  flow_review: "Flow review",
  deploy: "Deploy",
  function_request: "Function",
  proposal: "Proposal",
  ai_action: "Rule action",
};

/** Which screen: Approvals (decisions on running or changing things) or Requests (deploys and new functions). */
export type InboxScreen = "approvals" | "requests";

export const SCREEN_KINDS: Record<InboxScreen, DecisionKind[]> = {
  approvals: ["approval", "flow_review", "ai_action", "proposal"],
  requests: ["deploy", "function_request"],
};

export function screenOf(route: ParsedRoute): InboxScreen {
  return route.originalView === "requests" ? "requests" : "approvals";
}

/** #approvals and #requests are two screens sharing the inbox parts; each starts fresh from its route. */
export function DecisionsInboxPage(props: RoutePageProps) {
  const screen = screenOf(props.route);
  return <InboxScreenPage key={screen} screen={screen} {...props} />;
}

function InboxScreenPage({ me, route, screen }: RoutePageProps & { screen: InboxScreen }) {
  const kinds = SCREEN_KINDS[screen];
  const has = (k: DecisionKind) => kinds.includes(k);
  const qc = useQueryClient();
  const canView = me.permissions.includes("view");
  const canCreateFnReq = me.permissions.includes("function.write");

  const deepLink = useMemo(
    () =>
      route.originalView === "requests" && !route.originalSegments.length
        ? ({ filter: me.permissions.includes("deploy.decide") ? "deploy" : "function_request" } as DeepLinkTarget)
        : resolveDecisionDeepLink(route),
    [route, me.permissions],
  );

  const [filter, setFilter] = useState<DecisionFilter>(() => deepLink?.filter ?? "all");
  const [statusScope, setStatusScope] = useState<StatusScope>("pending");
  const [result, setResult] = useState("");
  const mine = statusScope === "mine";
  const forMe = filter === "deploy" && statusScope === "pending";
  const mineQ = useQuery({
    queryKey: ["decisions", "mine"],
    queryFn: () =>
      api.get<{ deploy_requests: DeployRequestSummary[]; function_requests: FunctionRequestSummary[] }>(
        "/api/me/requests",
      ),
    enabled: canView && mine && screen === "requests",
  });
  const [search, setSearch] = useState("");
  const [selectedKey, setSelectedKey] = useState<string | null>(() =>
    deepLink?.kind && deepLink?.id ? `${deepLink.kind}:${deepLink.id}` : null,
  );
  const [newFrOpen, setNewFrOpen] = useState(false);
  const appliedDeepLinkRef = useRef<string | null>(null);

  const approvalsQ = useQuery({
    queryKey: ["decisions", "approvals"],
    queryFn: () => api.get<{ approvals: ApprovalRecord[] }>("/api/approvals"),
    enabled: canView && has("approval"),
  });

  const deploysQ = useQuery({
    queryKey: ["decisions", "deploy-requests", forMe],
    queryFn: () =>
      api.get<{ requests: DeployRequestSummary[] }>(
        forMe ? "/api/deploy-requests?scope=pending" : "/api/deploy-requests",
      ),
    enabled: canView && !mine && has("deploy"),
  });

  const fnReqsQ = useQuery({
    queryKey: ["decisions", "function-requests"],
    queryFn: () => api.get<{ requests: FunctionRequestSummary[] }>("/api/function-requests"),
    enabled: canView && has("function_request"),
  });

  const proposalsQ = useQuery({
    queryKey: ["decisions", "proposals"],
    queryFn: () => api.get<{ proposals: ProposalRecord[] }>("/api/proposals"),
    enabled: canView && has("proposal"),
  });

  const flowReviewsQ = useQuery({
    queryKey: ["decisions", "flow-reviews"],
    queryFn: () => api.get<{ reviews: FlowReviewStep[] }>("/api/flow-reviews"),
    enabled: canView && has("flow_review"),
  });

  const aiActionsQ = useQuery({
    queryKey: ["decisions", "incident-action-approvals"],
    queryFn: () => api.get<{ approvals: AiActionApproval[] }>("/api/incident-action-approvals"),
    enabled: canView && has("ai_action") && me.permissions.includes("incident.view"),
  });

  const allItems = useMemo(
    () =>
      normalizeDecisionItems({
        aiActions: mine ? [] : aiActionsQ.data?.approvals,
        approvals: mine ? [] : approvalsQ.data?.approvals,
        deploys: mine ? mineQ.data?.deploy_requests : deploysQ.data?.requests,
        functionRequests: mine ? mineQ.data?.function_requests : fnReqsQ.data?.requests,
        proposals: mine ? [] : proposalsQ.data?.proposals,
        flowReviews: mine ? [] : flowReviewsQ.data?.reviews,
      }).filter((i) => kinds.includes(i.kind)),
    [approvalsQ.data, deploysQ.data, fnReqsQ.data, proposalsQ.data, aiActionsQ.data, flowReviewsQ.data, mine, mineQ.data, kinds],
  );

  // Sync selection & filters once per route deep link.
  useEffect(() => {
    const token = route.raw;
    if (!deepLink) {
      if (appliedDeepLinkRef.current) {
        setFilter("all");
        setStatusScope("pending");
        setSelectedKey(null);
      }
      appliedDeepLinkRef.current = null;
      return;
    }
    const targetKey = deepLink.kind && deepLink.id ? `${deepLink.kind}:${deepLink.id}` : null;
    if (appliedDeepLinkRef.current !== token) {
      appliedDeepLinkRef.current = token;
      setSearch("");
      setStatusScope("pending");
      if (!targetKey) setSelectedKey(null);
      if (deepLink.filter) {
        setFilter(deepLink.filter);
      } else if (targetKey) {
        setFilter("all");
      }
      if (targetKey) {
        setSelectedKey(targetKey);
      }
    }
    if (targetKey && selectedKey === targetKey && statusScope === "pending") {
      const found = allItems.find((i) => i.key === targetKey);
      if (found && !found.isPending) {
        setStatusScope("all");
      }
    }
  }, [route.raw, deepLink, allItems, selectedKey]);

  const counts = useMemo(() => {
    const c: Record<DecisionFilter, number> = {
      all: 0,
      approval: 0,
      flow_review: 0,
      deploy: 0,
      function_request: 0,
      proposal: 0,
      ai_action: 0,
    };
    for (const item of allItems) {
      if (statusScope === "pending" && !item.isPending) continue;
      c.all++;
      c[item.kind]++;
    }
    return c;
  }, [allItems, statusScope]);

  const awaitingCount = useMemo(() => allItems.filter((i) => i.isPending && i.canDecide).length, [allItems]);

  // Filter first so a bundle with one visible file has only single-file controls.
  // Keyboard navigation follows the same order as the grouped queue.
  const queue = useMemo(() => {
    const groups = new Map<string, DecisionItem[]>();
    for (const item of filterDecisionItems(allItems, filter, statusScope, search)) {
      const key = item.bundle ? `bundle:${item.bundle}` : item.key;
      const group = groups.get(key) ?? [];
      group.push(item);
      groups.set(key, group);
    }
    return Array.from(groups.values());
  }, [allItems, filter, statusScope, search]);
  const filteredItems = useMemo(() => queue.flat(), [queue]);
  const visibleDeploys = filteredItems
    .filter((item) => item.kind === "deploy")
    .map((item) => item.raw as DeployRequestSummary);
  const activeItem = useMemo(() => {
    if (selectedKey) {
      const inFiltered = filteredItems.find((i) => i.key === selectedKey);
      if (inFiltered) return inFiltered;
      if (
        deepLink?.id &&
        selectedKey === `${deepLink.kind}:${deepLink.id}` &&
        !search &&
        !allItems.some((i) => i.key === selectedKey)
      )
        return null;
    }
    return filteredItems[0] ?? null;
  }, [selectedKey, filteredItems, deepLink, allItems, search]);

  // Keyboard j/k (and ArrowDown/ArrowUp) navigation across the queue.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || document.querySelector("dialog[open]")) return;
      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && target?.closest?.('[role="region"][tabindex]')) return;
      if (filteredItems.length === 0) return;

      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const curIdx = activeItem ? filteredItems.findIndex((i) => i.key === activeItem.key) : -1;
        const nextIdx = curIdx < 0 ? 0 : Math.min(filteredItems.length - 1, curIdx + 1);
        setSelectedKey(filteredItems[nextIdx].key);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const curIdx = activeItem ? filteredItems.findIndex((i) => i.key === activeItem.key) : 0;
        const prevIdx = Math.max(0, curIdx - 1);
        setSelectedKey(filteredItems[prevIdx].key);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [filteredItems, activeItem]);

  const refreshAll = useCallback(() => {
    void qc.invalidateQueries({ queryKey: ["decisions"] });
    void qc.invalidateQueries({ queryKey: ["overview"] });
  }, [qc]);

  if (!canView) {
    return (
      <PageLayout archetype="workspace" className="p-6">
        <EmptyState
          title={`No access to ${screen === "requests" ? "Requests" : "Approvals"}`}
          description="Your account does not include the view permission."
        />
      </PageLayout>
    );
  }

  const isLoading = mine
    ? mineQ.isLoading
    : filter === "deploy"
      ? deploysQ.isLoading
      : approvalsQ.isLoading && deploysQ.isLoading && fnReqsQ.isLoading && proposalsQ.isLoading;

  const allTabs: Array<{ id: DecisionFilter; label: string }> = [
    { id: "all", label: "All" },
    { id: "approval", label: "Approvals" },
    { id: "flow_review", label: "Flow reviews" },
    { id: "deploy", label: "Deploys" },
    { id: "function_request", label: "Functions" },
    { id: "proposal", label: "Proposals" },
    ...(me.permissions.includes("incident.view") ? [{ id: "ai_action" as const, label: "Rule actions" }] : []),
  ];
  const filterTabs = allTabs.filter((t) => t.id === "all" || kinds.includes(t.id as DecisionKind));

  const directTarget =
    !activeItem && deepLink?.kind && deepLink?.id && selectedKey === `${deepLink.kind}:${deepLink.id}`
      ? { kind: deepLink.kind, id: deepLink.id }
      : null;

  const queueHeader = (
    <>
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[length:var(--fs-head)] tracking-[-0.015em] font-semibold text-[var(--ink-1)]">
          {screen === "requests" ? "Requests" : "Approvals"}
        </h2>
        <div className="flex items-center gap-1 shrink-0">
          {canCreateFnReq && (
            <Button size="sm" variant="secondary" onClick={() => setNewFrOpen(true)} title="New function request">
              <Plus className="h-3.5 w-3.5" />
              New
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={refreshAll} title="Refresh queues" aria-label="Refresh">
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <a href="#help/approval" className="text-xs text-[var(--accent)]">
          How approval works
        </a>
        {awaitingCount > 0 && <Badge tone="major">{awaitingCount} awaiting you</Badge>}
      </div>
      <FieldError message={result || (mine ? mineQ.error?.message : deploysQ.error?.message)} />
      {/* Filter tabs + Pending/All toggle */}
      <div
        className="flex flex-wrap items-center gap-1"
        role="tablist"
        aria-label="Decision queue filters"
      >
        {filterTabs.map((tab) => {
          const active = filter === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`filter-tab-${tab.id}`}
              onClick={() => {
                if (mine) setStatusScope("pending");
                setFilter(tab.id);
                setSelectedKey(null);
              }}
              className={cn(
                "inline-flex grow basis-[28%] justify-center items-center gap-1 rounded-[var(--r-md)] px-1.5 py-1 text-xs font-medium whitespace-nowrap transition-colors cursor-pointer",
                active
                  ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                  : "text-[var(--ink-3)] hover:bg-[var(--bg-hover)] hover:text-[var(--ink-1)]",
              )}
            >
              <span>{tab.label}</span>
              <span className="text-[10.5px]">{counts[tab.id]}</span>
            </button>
          );
        })}
      </div>

      <div className="flex items-center gap-1.5">
        <div className="relative flex-1 min-w-0">
          <Search className="h-3.5 w-3.5 text-[var(--ink-3)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter queue (j / k)..."
            className="pl-8 h-[var(--control-h-sm)]"
            aria-label="Filter decisions queue"
          />
        </div>
        <div className="inline-flex h-[var(--control-h-sm)] rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface-2)] p-0.5 text-xs shrink-0">
          <button
            type="button"
            data-testid="scope-pending"
            onClick={() => setStatusScope("pending")}
            className={cn(
              "rounded-[var(--r-sm)] px-2 py-0.5 font-medium cursor-pointer transition-colors",
              statusScope === "pending"
                ? "bg-[var(--bg-surface)] text-[var(--ink-1)] shadow-2xs"
                : "text-[var(--ink-3)] hover:text-[var(--ink-1)]",
            )}
          >
            {forMe ? "For me" : "Pending"}
          </button>
          <button
            type="button"
            data-testid="scope-all"
            onClick={() => setStatusScope("all")}
            className={cn(
              "rounded-[var(--r-sm)] px-2 py-0.5 font-medium cursor-pointer transition-colors",
              statusScope === "all"
                ? "bg-[var(--bg-surface)] text-[var(--ink-1)] shadow-2xs"
                : "text-[var(--ink-3)] hover:text-[var(--ink-1)]",
            )}
          >
            All
          </button>
          {screen === "requests" && (
            <button
              className={cn("rounded px-2 py-0.5 cursor-pointer", mine && "bg-[var(--bg-surface)] text-[var(--ink-1)]")}
              onClick={() => {
                setStatusScope("mine");
                setFilter("all");
                setSelectedKey(null);
              }}
            >
              Mine
            </button>
          )}
        </div>
      </div>
    </>
  );

  function row(item: DecisionItem, multi = false) {
    const selected = activeItem?.key === item.key;
    return (
      <QueueItem
        key={item.key}
        active={selected}
        testId={`decision-item-${item.key}`}
        onClick={() => setSelectedKey(item.key)}
      >
        <div className="flex items-center justify-between gap-2 w-full">
          <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
            {item.severity ? <SeverityPill severity={item.severity} /> : <StatePill state={item.status} />}
            <Badge tone="neutral">{KIND_LABELS[item.kind]}</Badge>
            {multi && (
              <Badge tone="accent">
                <Layers className="h-2.5 w-2.5" />
                bundle
              </Badge>
            )}
          </div>
          <span className="text-xs text-[var(--ink-3)] whitespace-nowrap shrink-0">{ago(item.created_ms)}</span>
        </div>

        <div className="text-[length:var(--fs-base)] font-semibold text-[var(--ink-1)] truncate w-full">
          {multi && "Diff · "}
          {item.title}
        </div>

        <div className="flex items-center justify-between gap-2 text-xs text-[var(--ink-3)] w-full">
          <span className="truncate">
            {item.requester} · {item.subtitle}
          </span>
          {!item.isPending && <StatePill state={item.status} />}
        </div>
      </QueueItem>
    );
  }
  const queueList = isLoading ? (
    <div className="p-3 space-y-2">
      {[0, 1, 2, 3].map((i) => (
        <Skeleton key={i} className="h-16 w-full rounded-[var(--r-md)]" />
      ))}
    </div>
  ) : filteredItems.length === 0 ? (
    <div className="p-8 text-center text-xs text-[var(--ink-3)]" data-testid="queue-empty">
      {mine
        ? "None."
        : forMe
          ? "Nothing is waiting for you."
          : filter === "deploy"
            ? "No deploy requests yet."
            : statusScope === "pending"
              ? "Nothing waiting in this view."
              : "No decision items match the current filter."}
    </div>
  ) : (
    <div role="region" aria-label="Decisions queue" data-testid="decisions-queue">
      {filter === "deploy" && (
        <h3 className="px-3 py-2 text-xs font-semibold">{forMe ? "Deploy requests for me" : "All deploy requests"}</h3>
      )}
      {queue.map((group) => {
        const item = group[0];
        if (item.kind !== "deploy") return row(item);
        const d = item.raw as DeployRequestSummary;
        const peers = group.map((child) => child.raw as DeployRequestSummary);
        const multi = peers.length > 1;
        return (
          <div key={item.key} className="border-b border-[var(--line-default)]">
            {!multi && row(item)}
            <div className="space-y-2 px-[19px] py-2.5 text-sm">
              {(multi || d.purpose) && (
                <div className="break-words text-[var(--ink-2)]">{d.purpose || "Requested together"}</div>
              )}
              {multi && (
                <div>
                  {peers.length} files → {d.action_group} · {d.requester}
                </div>
              )}
              <DeployActions inline items={peers} onResult={setResult} />
            </div>
            {multi && group.map((child) => row(child, true))}
          </div>
        );
      })}
    </div>
  );

  const detailNode = (
    <div className="h-full min-h-0 flex flex-col" data-testid="decisions-detail-pane">
      {activeItem ? (
        activeItem.kind === "approval" ? (
          <ApprovalDetailPane id={activeItem.id} me={me} onMutated={refreshAll} />
        ) : activeItem.kind === "flow_review" ? (
          <FlowReviewPane key={activeItem.key} id={activeItem.id} onMutated={refreshAll} />
        ) : activeItem.kind === "deploy" ? (
          <DeployDetailPane
            key={activeItem.key}
            id={activeItem.id}
            me={me}
            bundlePeers={visibleDeploys}
            onResult={setResult}
            onMutated={refreshAll}
          />
        ) : activeItem.kind === "function_request" ? (
          <FunctionRequestPane
            id={activeItem.id}
            me={me}
            onMutated={refreshAll}
            onCreated={(newId) => {
              setFilter("all");
              setSelectedKey(`function_request:${newId}`);
            }}
          />
        ) : activeItem.kind === "ai_action" ? (
          <AiActionPane key={activeItem.key} a={activeItem.raw as AiActionApproval} onMutated={refreshAll} />
        ) : (
          <ProposalDetailPane
            key={activeItem.key}
            proposal={activeItem.raw as ProposalRecord}
            me={me}
            onMutated={refreshAll}
          />
        )
      ) : directTarget ? (
        directTarget.kind === "approval" ? (
          <ApprovalDetailPane id={directTarget.id} me={me} onMutated={refreshAll} />
        ) : directTarget.kind === "flow_review" ? (
          <FlowReviewPane id={directTarget.id} onMutated={refreshAll} />
        ) : directTarget.kind === "deploy" ? (
          <DeployDetailPane
            id={directTarget.id}
            me={me}
            bundlePeers={visibleDeploys}
            onResult={setResult}
            onMutated={refreshAll}
          />
        ) : directTarget.kind === "function_request" ? (
          <FunctionRequestPane id={directTarget.id} me={me} onMutated={refreshAll} />
        ) : (
          <div className="p-8">
            <EmptyState title="Proposal not found" description={`No proposal #${directTarget.id} was found.`} />
          </div>
        )
      ) : (
        <div className="p-8 my-auto">
          <EmptyState
            title="Select a decision"
            description="Choose an approval, deploy request, function request, or proposal from the queue to inspect risk details and act."
          />
        </div>
      )}
    </div>
  );

  return (
    <PageLayout archetype="workspace" data-testid="decisions-inbox-page">
      <SplitInboxLayout queueHeader={queueHeader} queueList={queueList} detail={detailNode} detailManaged />

      <NewFunctionRequestDialog
        open={newFrOpen}
        onOpenChange={setNewFrOpen}
        onCreated={(newId) => {
          refreshAll();
          setFilter("all");
          setSelectedKey(`function_request:${newId}`);
        }}
      />
    </PageLayout>
  );
}
