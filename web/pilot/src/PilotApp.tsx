// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { VircaBrand } from "@virca/ui/icons";
import { Activity, BarChart3, Database, FileClock, History, HeartPulse, ListTree, Moon, ScrollText, Settings, Sun, X } from "lucide-react";
import { Suspense, useEffect, useState, type ComponentType } from "react";
import { api, setCsrfToken, setUnauthorizedHandler } from "../../src/api/client";
import type { MeResponse } from "../../src/api/types";
import { PageLayout } from "../../src/components/layout/PageLayout";
import { Button } from "../../src/components/ui/Button";
import { EmptyState, Skeleton } from "../../src/components/ui/Card";
import { ErrorBoundary } from "../../src/components/ui/ErrorBoundary";
import { ErrorNotice } from "../../src/components/ui/ErrorNotice";
import { AuditPage } from "../../src/features/audit/AuditPage";
import { DatabasePage } from "../../src/features/database/DatabasePage";
import { SettingsHistoryPage } from "../../src/features/settings/core/SettingsHistoryPage";
import { LogViewer } from "../../src/features/server-log/LogViewer";
import { cn } from "../../src/lib/format";
import { readStoredTheme, subscribeTheme, toggleTheme, type Theme } from "../../src/lib/theme";
import { parseHash } from "../../src/router/hashRouter";
import { usePilotRoute, type PilotView } from "./route";
import { AiPage } from "./settings/AiPage";
import { TracesPage } from "./traces/TracesPage";
import { HealthPage } from "./health/HealthPage";
import { RunsPage } from "./runs/RunsPage";
import { UsagePage } from "./usage/UsagePage";
import { nodeIndex, vservGet, vservRoot } from "./vserv";
import { VpilotPicker } from "./VpilotPicker";

export interface PilotInfo {
  node: string;
  version: string;
  name: string;
  can_manage: boolean;
  running: number;
  max_running: number;
}

interface NavItem {
  view: PilotView;
  label: string;
  icon: ComponentType<{ className?: string }>;
  /** Only for people who may change settings (pilot.manage). */
  manage?: boolean;
}

const NAV: { group: string; items: NavItem[] }[] = [
  {
    group: "AI",
    items: [
      { view: "settings", label: "AI settings", icon: Settings },
      { view: "traces", label: "Traces", icon: ListTree },
      { view: "usage", label: "Usage", icon: BarChart3 },
      { view: "runs", label: "Runs", icon: Activity },
    ],
  },
  {
    group: "System",
    items: [
      { view: "health", label: "Health", icon: HeartPulse },
      { view: "history", label: "Settings history", icon: History },
      { view: "audit", label: "Audit Log", icon: FileClock },
      { view: "database", label: "DB Explorer", icon: Database, manage: true },
      { view: "logs", label: "VPILOT Log", icon: ScrollText, manage: true },
    ],
  },
];

const TITLES: Record<PilotView, string> = {
  health: "Health",
  settings: "AI settings",
  traces: "Traces",
  usage: "Usage",
  runs: "Runs",
  history: "Settings history",
  audit: "Audit Log",
  database: "DB Explorer",
  logs: "VPILOT Log",
};

/**
 * The console opens in its own tab: Close shuts it, and when the browser refuses (a tab the person
 * opened themselves), goes to VIRCA instead.
 */
export function closeConsole(win: Pick<Window, "close" | "closed" | "location"> = window) {
  win.close();
  setTimeout(() => {
    if (!win.closed) win.location.assign(vservRoot());
  }, 150);
}

function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(() => readStoredTheme());
  useEffect(() => subscribeTheme(setTheme), []);
  return (
    <button
      type="button"
      aria-label={theme === "dark" ? "Switch to Light color theme" : "Switch to Dark color theme"}
      onClick={() => setTheme((prev) => toggleTheme(prev))}
      className="inline-flex h-[var(--control-h-sm)] items-center gap-1.5 rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface)] px-2.5 text-xs font-medium text-[var(--ink-2)] hover:text-[var(--ink-1)] cursor-pointer"
    >
      {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
      <span>{theme === "dark" ? "Light" : "Dark"}</span>
    </button>
  );
}

/** The VPILOT console: VIRCA's shell (sidebar, top bar, pages) around VPILOT's own screens. */
export function PilotApp() {
  const route = usePilotRoute();
  const me = useQuery({ queryKey: ["vserv", "me"], queryFn: () => vservGet<MeResponse>("/api/me") });
  const info = useQuery({
    queryKey: ["pilot", "info"],
    queryFn: () => api.get<PilotInfo>("/api/info"),
    enabled: !!me.data,
    refetchInterval: 15_000,
  });

  useEffect(() => {
    if (me.data) setCsrfToken(me.data.csrf);
    setUnauthorizedHandler(() => window.location.assign(vservRoot()));
    return () => setUnauthorizedHandler(null);
  }, [me.data]);

  if (me.error) {
    return (
      <div className="flex h-screen items-center justify-center bg-[var(--bg-canvas)] p-6">
        <EmptyState
          title="Sign in to VIRCA first"
          description="The VPILOT console opens through VIRCA with your VIRCA account."
          action={<a className="text-[var(--accent)] hover:underline" href={vservRoot()}>Open VIRCA</a>}
        />
      </div>
    );
  }
  if (!me.data) {
    return (
      <div className="p-6 space-y-3 bg-[var(--bg-canvas)] h-screen">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const canManage = me.data.permissions.includes("pilot.manage");
  const here = nodeIndex();
  const addr = info.data?.node ? info.data.node.split(" ").slice(1).join(" ") : "";
  const view = !canManage && (route.view === "database" || route.view === "logs") ? "health" : route.view;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--ink-1)]">
      <aside className="w-[var(--rail-w,236px)] shrink-0 border-r border-[var(--line-default)] bg-[var(--shell-chrome-bg)] flex flex-col h-full select-none">
        <div className="shrink-0 px-3.5 pt-3.5 pb-2.5">
          <VircaBrand wordmark="VIRCA PILOT" version={info.data ? `v${info.data.version}` : undefined} size="md" className="w-full" />
        </div>
        <nav aria-label="VPILOT" className="flex-1 min-h-0 overflow-y-auto px-3 py-1 space-y-3.5">
          {NAV.map((g) => {
            const items = g.items.filter((i) => !i.manage || canManage);
            if (!items.length) return null;
            return (
              <div key={g.group}>
                <div className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--ink-3)]">{g.group}</div>
                <ul className="space-y-0.5 list-none m-0 p-0">
                  {items.map(({ view: v, label, icon: Icon }) => (
                    <li key={v}>
                      <a
                        href={`#${v}`}
                        aria-current={view === v ? "page" : undefined}
                        className={cn(
                          "flex items-center gap-2 rounded-[var(--r-md)] px-2.5 py-1.5 text-[length:var(--fs-base)] font-medium transition-colors duration-150 no-underline",
                          view === v
                            ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
                            : "text-[var(--ink-2)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
                        )}
                      >
                        <Icon className="h-[15px] w-[15px] shrink-0" />
                        <span className="truncate">{label}</span>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </nav>
        <div className="shrink-0 border-t border-[var(--line-default)] px-3 py-2.5 flex items-center gap-2">
          <span className="h-7 w-7 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-ink)] inline-flex items-center justify-center text-xs font-bold shrink-0">
            {me.data.username.slice(0, 1).toUpperCase()}
          </span>
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate text-xs font-semibold text-[var(--ink-1)]">{me.data.username}</span>
            <span className="block truncate text-xs text-[var(--ink-3)]">{canManage ? "Manages AI" : "Views AI"}</span>
          </span>
        </div>
      </aside>

      <div className="flex flex-1 flex-col min-w-0 overflow-hidden">
        <header className="virca-topbar h-[var(--bar-h,48px)] shrink-0 border-b border-[var(--line-default)] bg-[var(--shell-chrome-bg)] px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-1.5 min-w-0 text-[length:var(--fs-base)]">
            <span className="text-[var(--ink-3)]">VIRCA PILOT</span>
            <VpilotPicker />
            <span className="text-[var(--ink-3)]">/</span>
            <h1 className="text-[length:var(--fs-title)] font-semibold text-[var(--ink-1)] truncate m-0">{TITLES[view]}</h1>
          </div>
          <div className="flex items-center gap-2">
            <span
              data-testid="pilot-node"
              className={cn(
                "hidden sm:inline-flex items-center gap-1.5 rounded-full border px-2.5 h-6 text-[11px] font-semibold whitespace-nowrap",
                info.error
                  ? "border-[var(--major-line)] bg-[var(--major-surface)] text-[var(--major-ink)]"
                  : "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]",
              )}
            >
              VPILOT #{here}{addr && ` · ${addr}`}
              {info.data && ` · ${info.data.running}/${info.data.max_running} runs`}
              {info.error && " · not answering"}
            </span>
            <ThemeToggle />
            <Button variant="ghost" size="sm" onClick={() => closeConsole()} aria-label="Close the VPILOT console">
              <X className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Close</span>
            </Button>
          </div>
        </header>
        <main className="flex-1 min-h-0 overflow-y-auto">
          <ErrorBoundary resetKey={route.raw}>
            <Suspense fallback={<div className="p-6"><Skeleton className="h-64 w-full" /></div>}>
              {info.error ? (
                <PageLayout archetype="fluid">
                  <ErrorNotice onRetry={() => void info.refetch()}>
                    VPILOT #{here} does not answer: {info.error.message}. Check it with bin/virca.sh status vpilot.
                  </ErrorNotice>
                </PageLayout>
              ) : view === "health" ? (
                <PageLayout archetype="fluid"><HealthPage canManage={canManage} /></PageLayout>
              ) : view === "usage" ? (
                <PageLayout archetype="fluid"><UsagePage route={route} /></PageLayout>
              ) : view === "runs" ? (
                <PageLayout archetype="fluid"><RunsPage /></PageLayout>
              ) : view === "history" ? (
                <PageLayout archetype="fluid">
                  <SettingsHistoryPage
                    prefixPlaceholder="llm."
                    description={
                      <>
                        The changes in this VPILOT's <a className="text-[var(--accent)] hover:underline" href="#audit">Audit Log</a>,
                        newest first: AI settings, routes (ai.route.&lt;task&gt;), budgets and profiles (profile.&lt;name&gt;), each
                        with who changed it and its old and new value. API keys show only as changed.
                      </>
                    }
                  />
                </PageLayout>
              ) : view === "audit" ? (
                <AuditPage title="Audit Log" />
              ) : view === "traces" ? (
                <PageLayout archetype="fluid"><TracesPage route={route} /></PageLayout>
              ) : view === "database" ? (
                <PageLayout archetype="fluid">
                  <DatabasePage route={parseHash(`#database/${route.segments.join("/")}`)} sqlConsole={false} />
                </PageLayout>
              ) : view === "logs" ? (
                <PageLayout archetype="fluid">
                  <LogViewer
                    endpoint="/api/logs"
                    follow="/api/logs/follow"
                    title="VPILOT Log"
                    description={
                      <>
                        This VPILOT's own log (vpilot.log.&lt;date&gt; in its log.dir): runs, model calls, MCP traffic and
                        errors, with secrets masked. Newest lines first; pick a day or Follow new lines as they are written.
                      </>
                    }
                  />
                </PageLayout>
              ) : (
                <PageLayout archetype="fluid"><AiPage me={me.data} /></PageLayout>
              )}
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}
