// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Cpu, ListTree, Settings } from "lucide-react";
import { useEffect, type ComponentType } from "react";
import { api, setCsrfToken, setUnauthorizedHandler } from "../../src/api/client";
import type { MeResponse } from "../../src/api/types";
import { Badge } from "../../src/components/ui/Badge";
import { Skeleton } from "../../src/components/ui/Card";
import { ErrorNotice } from "../../src/components/ui/ErrorNotice";
import { cn } from "../../src/lib/format";
import { usePilotRoute, type PilotRoute } from "./route";
import { AiPage } from "./settings/AiPage";
import { TracesPage } from "./traces/TracesPage";
import { nodeHref, nodeIndex, vservGet, vservRoot } from "./vserv";

export interface PilotInfo {
  node: string;
  version: string;
  name: string;
  can_manage: boolean;
  running: number;
  max_running: number;
}

const NAV: { view: PilotRoute["view"]; label: string; icon: ComponentType<{ className?: string }> }[] = [
  { view: "settings", label: "AI settings", icon: Settings },
  { view: "traces", label: "Traces", icon: ListTree },
];

/** The VPILOT console: a sidebar of screens (more to come: progress, LLM usage) and the screen. */
export function PilotApp() {
  const route = usePilotRoute();
  const me = useQuery({ queryKey: ["vserv", "me"], queryFn: () => vservGet<MeResponse>("/api/me") });
  const info = useQuery({
    queryKey: ["pilot", "info"],
    queryFn: () => api.get<PilotInfo>("/api/info"),
    enabled: !!me.data,
    refetchInterval: 15_000,
  });
  const nodes = useQuery({
    queryKey: ["vserv", "pilot-nodes"],
    queryFn: () => vservGet<{ nodes: { index: number; addr: string }[] }>("/api/pilot/nodes"),
    enabled: !!me.data,
  });

  useEffect(() => {
    if (me.data) setCsrfToken(me.data.csrf);
    setUnauthorizedHandler(() => window.location.assign(vservRoot()));
    return () => setUnauthorizedHandler(null);
  }, [me.data]);

  if (me.error) {
    return (
      <div className="p-6">
        <ErrorNotice>Sign in to VIRCA first: <a href={vservRoot()}>open VIRCA</a>.</ErrorNotice>
      </div>
    );
  }
  if (!me.data) return <div className="p-6"><Skeleton className="h-32 w-full" /></div>;

  const here = nodeIndex();
  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--ink-1)]">
      <aside className="w-[var(--rail-w,236px)] shrink-0 border-r border-[var(--line-default)] bg-[var(--shell-chrome-bg)] flex flex-col h-full">
        <div className="px-3.5 pt-3.5 pb-2.5 flex items-center gap-2">
          <Cpu className="h-5 w-5 text-[var(--accent)]" />
          <strong className="text-[length:var(--fs-title)]">VPILOT</strong>
          {info.data && <span className="text-xs text-[var(--ink-3)]">v{info.data.version}</span>}
        </div>
        <nav aria-label="VPILOT" className="flex-1 px-3 py-1">
          <ul className="space-y-0.5 list-none m-0 p-0">
            {NAV.map(({ view, label, icon: Icon }) => (
              <li key={view}>
                <a
                  href={`#${view}`}
                  aria-current={route.view === view ? "page" : undefined}
                  className={cn(
                    "flex items-center gap-2 rounded-[var(--r-md)] px-2.5 py-1.5 text-[length:var(--fs-base)] font-medium no-underline",
                    route.view === view
                      ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
                      : "text-[var(--ink-2)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
                  )}
                >
                  <Icon className="h-[15px] w-[15px] shrink-0" />
                  {label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <a href={vservRoot()} className="m-3 flex items-center gap-2 text-xs text-[var(--ink-3)] no-underline hover:text-[var(--ink-1)]">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to VIRCA
        </a>
      </aside>
      <main className="flex-1 min-w-0 overflow-y-auto">
        <header className="flex flex-wrap items-center gap-3 border-b border-[var(--line-default)] px-6 py-3">
          <h1 className="m-0 text-[length:var(--fs-title)] font-semibold">
            {route.view === "traces" ? "Traces" : "AI settings"}
          </h1>
          <span className="text-xs text-[var(--ink-3)]" data-testid="pilot-node">
            VPILOT #{here}{info.data?.node ? ` · ${info.data.node.split(" ").slice(1).join(" ")}` : ""}
          </span>
          {info.data && (
            <Badge tone="neutral">{info.data.running}/{info.data.max_running} runs</Badge>
          )}
          {(nodes.data?.nodes.length ?? 0) > 1 && (
            <label className="ml-auto flex items-center gap-2 text-xs">
              VPILOT
              <select
                aria-label="VPILOT"
                value={here}
                onChange={(e) => window.location.assign(nodeHref(Number(e.target.value)) + window.location.hash)}
                className="rounded border border-[var(--line-default)] bg-[var(--bg-surface)] px-1 py-0.5"
              >
                {nodes.data!.nodes.map((n) => <option key={n.index} value={n.index}>#{n.index} {n.addr}</option>)}
              </select>
            </label>
          )}
        </header>
        <div className="p-6">
          {info.error ? (
            <ErrorNotice onRetry={() => void info.refetch()}>VPILOT #{here} does not answer: {info.error.message}</ErrorNotice>
          ) : route.view === "traces" ? (
            <TracesPage route={route} />
          ) : (
            <AiPage me={me.data} />
          )}
        </div>
      </main>
    </div>
  );
}
