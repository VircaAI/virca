// SPDX-License-Identifier: AGPL-3.0-only

import { ErrorBoundary } from "../ui/ErrorBoundary";
import { useQuery } from "@tanstack/react-query";
import { Suspense, useEffect, useState } from "react";
import { api } from "../../api/client";
import type { MeResponse, OverviewResponse } from "../../api/types";
import { UI_CONTRACT } from "../../contracts";
import { navigate, isRouteAllowed, useHashRoute } from "../../router/hashRouter";
import { isRouteView, ROUTE_ARCHETYPES, ROUTE_COMPONENTS, VIEW_TITLES } from "../../router/routes";
import { Skeleton } from "../ui/Card";
import { CommandPalette } from "./CommandPalette";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { WelcomeDialog } from "./WelcomeDialog";

function findPillarLabel(view: string): string {
  if (view === "decisions") return "Automation";
  for (const p of UI_CONTRACT.pillars) {
    if (p.items.some((i) => i.view === view)) return p.label;
  }
  return "VIRCA";
}

export function AppShell({
  me,
  onLogout,
}: {
  me: MeResponse;
  onLogout: () => Promise<void>;
}) {
  const route = useHashRoute();
  const [cmdOpen, setCmdOpen] = useState(false);
  const canView = me.permissions.includes("view");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const overview = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<OverviewResponse>("/api/overview"),
    enabled: canView,
    refetchInterval: 30_000,
  });

  const pendingApprovals = (overview.data?.waiting?.approvals_for_me ?? 0) + (overview.data?.waiting?.flow_reviews_for_me ?? 0);
  const pendingRequests =
    (overview.data?.waiting?.deploy_requests_for_me ?? 0) +
    (overview.data?.waiting?.open_function_requests ?? 0);

  const runs24h = overview.data
    ? Object.values(overview.data.runs_24h || {}).reduce((acc, n) => acc + n, 0) + (overview.data.flow_runs_24h || 0)
    : 0;

  const allowed = isRouteAllowed(route.view, me.permissions);
  const effectiveView = allowed && isRouteView(route.view) ? route.view : "overview";
  useEffect(() => {
    if (effectiveView !== route.view) navigate("overview", true);
  }, [effectiveView, route]);
  const PageComponent = ROUTE_COMPONENTS[effectiveView];
  const title = VIEW_TITLES[effectiveView] || "VIRCA";
  const pillarLabel = findPillarLabel(effectiveView);
  const archetype = ROUTE_ARCHETYPES[effectiveView];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--ink-1)]">
      <Sidebar
        me={me}
        activeView={effectiveView}
        pendingApprovals={pendingApprovals}
        pendingRequests={pendingRequests}
        hostCount={overview.data?.hosts?.total ?? 0}
        runs24h={runs24h}
        onOpenCommand={() => setCmdOpen(true)}
      />
      <div className="flex flex-1 flex-col min-w-0 overflow-hidden">
        <Topbar
          me={me}
          pillarLabel={pillarLabel}
          title={title}
          activeHosts={overview.data?.hosts?.active}
          totalHosts={overview.data?.hosts?.total}
          onLogout={onLogout}
        />
        <main
          data-page-archetype={archetype}
          className={archetype === "workspace" ? "flex-1 min-h-0 overflow-hidden" : "flex-1 min-h-0 overflow-y-auto"}
        >
          <ErrorBoundary resetKey={route.raw}>
            <Suspense
              fallback={
                <div className="p-6 space-y-3">
                  <Skeleton className="h-8 w-48" />
                  <Skeleton className="h-64 w-full" />
                </div>
              }
            >
              <PageComponent me={me} route={route} />
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
      <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} me={me} />
      <WelcomeDialog />
    </div>
  );
}
