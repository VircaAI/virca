// SPDX-License-Identifier: AGPL-3.0-only

import { VircaBrand } from "@virca/ui/icons";
import {
  Activity,
  AlertTriangle,
  BookOpen,
  CalendarClock,
  FileText,
  CheckSquare,
  Cpu,
  ExternalLink,
  Database,
  FileCode2,
  GitBranch,
  HelpCircle,
  Info,
  KeyRound,
  Layers,
  LayoutDashboard,
  MessageSquareMore,
  ScrollText,
  Search,
  Send,
  Server,
  Settings,
  ShieldCheck,
  Users,
} from "lucide-react";
import { Bot, ChevronDown, ChevronRight, Workflow } from "lucide-react";
import { useEffect, useState, type ComponentType, type ReactNode } from "react";
import { api } from "../../api/client";
import type { NavItemContract } from "../../contracts";
import type { MeResponse } from "../../api/types";
import { getVisiblePillars } from "../../contracts";
import { cn } from "../../lib/format";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";
import { navigate } from "../../router/hashRouter";

const VIEW_ICONS: Record<string, ComponentType<{ className?: string }>> = {
  overview: LayoutDashboard,
  approvals: CheckSquare,
  "ai-approver": Bot,
  requests: Send,
  incidents: AlertTriangle,
  "incident-pipeline": Workflow,
  ask: MessageSquareMore,
  runs: Activity,
  "action-logs": ScrollText,
  hosts: Server,
  groups: Layers,
  functions: FileCode2,
  books: BookOpen,
  flows: GitBranch,
  schedules: CalendarClock,
  pages: FileText,
  mcp: KeyRound,
  users: Users,
  roles: ShieldCheck,
  chain: GitBranch,
  audit: ShieldCheck,
  "server-log": FileText,
  "vgent-log": Server,
  "ai-approver-decisions": Bot,
  database: Database,
  settings: Settings,
};

const GROUPS_KEY = "virca.sidebar.groups";

const GROUP_ICONS: Record<string, ComponentType<{ className?: string }>> = {
  Logs: ScrollText,
  Library: BookOpen,
};

type NavEntry = { item: NavItemContract } | { group: string; items: NavItemContract[] };

/** Items in order, with each group's items gathered at the place of its first one. */
function groupItems(items: NavItemContract[]): NavEntry[] {
  const out: NavEntry[] = [];
  for (const item of items) {
    if (!item.group) {
      out.push({ item });
      continue;
    }
    const g = out.find((e): e is { group: string; items: NavItemContract[] } => "group" in e && e.group === item.group);
    if (g) g.items.push(item);
    else out.push({ group: item.group, items: [item] });
  }
  return out;
}

export function Sidebar({
  me,
  activeView,
  pendingApprovals,
  pendingRequests,
  hostCount = 0,
  runs24h = 0,
  onOpenCommand,
}: {
  me: MeResponse;
  activeView: string;
  pendingApprovals: number;
  pendingRequests: number;
  hostCount?: number;
  runs24h?: number;
  onOpenCommand?: () => void;
}) {
  // The real server version (GET /api/about), never a hardcoded one.
  const [serverVersion, setServerVersion] = useState("");
  useEffect(() => {
    let live = true;
    api
      .get<{ vserv?: { version?: string } }>("/api/about")
      .then((v) => {
        if (live) setServerVersion(v.vserv?.version ?? "");
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, []);
  const pillars = getVisiblePillars(me.permissions);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(window.localStorage.getItem(GROUPS_KEY) ?? "{}") as Record<string, boolean>;
    } catch {
      return {};
    }
  });
  // Going to a page of a group opens it once; the user can still close it while on that page.
  const [openedFor, setOpenedFor] = useState("");
  if (openedFor !== activeView) {
    setOpenedFor(activeView);
    // The section and the group holding the page open (sections are stored as "section:<id>", open
    // unless closed).
    const pillar = pillars.find((p) => p.items.some((i) => i.view === activeView));
    const group = pillar?.items.find((i) => i.view === activeView)?.group;
    const next = { ...openGroups };
    if (pillar && next[`section:${pillar.id}`] === false) next[`section:${pillar.id}`] = true;
    if (group && !next[group]) next[group] = true;
    if (JSON.stringify(next) !== JSON.stringify(openGroups)) setOpenGroups(next);
  }
  function toggleGroup(group: string, open: boolean) {
    const next = { ...openGroups, [group]: !open };
    setOpenGroups(next);
    try {
      window.localStorage.setItem(GROUPS_KEY, JSON.stringify(next));
    } catch {
      // The choice is only remembered when storage works.
    }
  }
  const initial = (me.username || "U").slice(0, 1).toUpperCase();
  const roleLabel = (me.roles || [me.role]).join(" · ");


  function renderItem(item: NavItemContract): ReactNode {
    const Icon = VIEW_ICONS[item.view] || LayoutDashboard;
    const active = activeView === item.view || (activeView === "decisions" && item.view === "approvals");
    const pending = item.view === "approvals" ? pendingApprovals : item.view === "requests" ? pendingRequests : 0;
    return (
      <li key={item.view}>
        <a
          href={`#${item.view}`}
          data-view={item.view}
          aria-current={active ? "page" : undefined}
          onClick={(e) => {
            e.preventDefault();
            navigate(`#${item.view}`);
          }}
          className={cn(
            "flex items-center justify-between gap-2 rounded-[var(--r-md)] px-2.5 py-1.5 text-[length:var(--fs-base)] font-medium transition-colors duration-150 no-underline",
            active
              ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
              : "text-[var(--ink-2)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
          )}
        >
          <span className="flex items-center gap-2 truncate">
            <Icon className="h-[15px] w-[15px] shrink-0" />
            <span className="truncate">{item.label}</span>
          </span>

          {pending > 0 && (
            <span
              data-testid={`sidebar-pending-${item.view}`}
              className="min-w-[20px] h-[18px] px-1.5 inline-flex items-center justify-center rounded-full border border-[var(--major-orange-border)] bg-[var(--major-orange-soft)] text-[11px] font-semibold text-[var(--major-orange)]"
            >
              {pending}
            </span>
          )}
          {item.view === "hosts" && hostCount > 0 && (
            <span className="min-w-[20px] h-[18px] px-1.5 inline-flex items-center justify-center rounded-full border border-[var(--line-default)] bg-[var(--bg-surface)] text-[11px] font-medium text-[var(--ink-3)]">
              {hostCount}
            </span>
          )}
          {item.view === "runs" && runs24h > 0 && (
            <span className="min-w-[20px] h-[18px] px-1.5 inline-flex items-center justify-center rounded-full border border-[var(--line-default)] bg-[var(--bg-surface)] text-[11px] font-medium text-[var(--ink-3)]">
              {runs24h}
            </span>
          )}
        </a>
      </li>
    );
  }

  return (
    <aside
      aria-label="Primary navigation"
      className="w-[var(--rail-w,236px)] shrink-0 border-r border-[var(--line-default)] bg-[var(--shell-chrome-bg)] flex flex-col h-full select-none"
    >
      <div className="shrink-0 px-3.5 pt-3.5 pb-2.5 flex flex-col gap-3">
        <button
          type="button"
          onClick={() => navigate("#overview")}
          className="w-full text-left cursor-pointer px-1 rounded-[var(--r-md)] hover:bg-[var(--shell-chrome-hover)] active:bg-[var(--shell-chrome-active)]"
        >
          <VircaBrand wordmark="VIRCA" version={serverVersion ? `v${serverVersion}` : ""} size="md" className="w-full" />
        </button>

        {onOpenCommand && (
          <button
            type="button"
            onClick={onOpenCommand}
            data-testid="quick-jump-trigger"
            className="w-full flex items-center gap-2 rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[length:var(--fs-base)] text-[var(--ink-3)] hover:bg-[var(--shell-chrome-hover)] active:bg-[var(--shell-chrome-active)] hover:border-[var(--line-strong)] hover:text-[var(--ink-2)] transition-colors cursor-pointer"
          >
            <Search className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">Jump to host, book...</span>
            <kbd className="ml-auto rounded border border-[var(--line-default)] bg-[var(--bg-surface)] px-1 py-0.5 text-[10px] font-medium text-[var(--ink-3)]">
              ⌘K
            </kbd>
          </button>
        )}
      </div>

      <nav className="flex-1 min-h-0 overflow-y-auto px-3 py-1 space-y-3.5">
        {pillars.map((pillar) => (
          <div key={pillar.id} data-pillar={pillar.id}>
            {pillar.label && (
              <div className="pb-1">
                <button
                  type="button"
                  data-section={pillar.id}
                  aria-expanded={openGroups[`section:${pillar.id}`] !== false}
                  onClick={() => toggleGroup(`section:${pillar.id}`, openGroups[`section:${pillar.id}`] !== false)}
                  className="w-full flex items-center gap-1 rounded-[var(--r-md)] px-2 py-0.5 text-left text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--ink-3)] hover:text-[var(--ink-1)] cursor-pointer"
                >
                  <span className="truncate">{pillar.label}</span>
                  {openGroups[`section:${pillar.id}`] !== false ? (
                    <ChevronDown className="ml-auto h-3 w-3" />
                  ) : (
                    <ChevronRight className="ml-auto h-3 w-3" />
                  )}
                </button>
              </div>
            )}
            {(!pillar.label || openGroups[`section:${pillar.id}`] !== false) && (
            <ul className="space-y-0.5 list-none m-0 p-0">
              {groupItems(pillar.items.filter((i) => !i.hidden)).map((entry) => {
                if (!("group" in entry)) return renderItem(entry.item);
                const holdsActive = entry.items.some((i) => i.view === activeView);
                const open = openGroups[entry.group] === true;
                return (
                  <li key={`group-${entry.group}`}>
                    <button
                      type="button"
                      aria-expanded={open}
                      data-group={entry.group}
                      onClick={() => toggleGroup(entry.group, open)}
                      className={cn(
                        "w-full flex items-center gap-2 rounded-[var(--r-md)] px-2.5 py-1.5 text-[length:var(--fs-base)] font-medium transition-colors duration-150 cursor-pointer",
                        holdsActive ? "text-[var(--ink-1)]" : "text-[var(--ink-2)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
                      )}
                    >
                      {(() => {
                        const GroupIcon = GROUP_ICONS[entry.group] || LayoutDashboard;
                        return <GroupIcon className="h-[15px] w-[15px] shrink-0" />;
                      })()}
                      <span className="truncate">{entry.group}</span>
                      {open ? <ChevronDown className="ml-auto h-3.5 w-3.5" /> : <ChevronRight className="ml-auto h-3.5 w-3.5" />}
                    </button>
                    {open && <ul className="mt-0.5 space-y-0.5 list-none m-0 pl-4">{entry.items.map(renderItem)}</ul>}
                  </li>
                );
              })}
            </ul>
            )}
          </div>
        ))}
      </nav>

      {canOpenPilot(me.permissions) && (
        <div className="shrink-0 px-3 pb-1">
          <a
            href={pilotHref("#settings")} target={PILOT_WINDOW}
            data-testid="pilot-link"
            className="flex items-center gap-2 rounded-[var(--r-md)] px-2.5 py-1.5 text-[length:var(--fs-base)] font-medium no-underline text-[var(--ink-2)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]"
          >
            <Cpu className="h-[15px] w-[15px] shrink-0" />
            <span className="truncate">VPILOT console</span>
            <ExternalLink className="ml-auto h-3 w-3 text-[var(--ink-3)]" />
          </a>
        </div>
      )}

      <div className="shrink-0 px-3 pt-1.5 pb-1 flex items-center gap-1 border-t border-[var(--line-subtle)]">
        <a
          href="#help"
          data-view="help"
          aria-current={activeView === "help" ? "page" : undefined}
          onClick={(e) => {
            e.preventDefault();
            navigate("#help");
          }}
          className={cn(
            "flex-1 inline-flex items-center justify-center gap-1.5 rounded-[var(--r-md)] px-2 py-1 text-[length:var(--fs-base)] font-medium no-underline",
            activeView === "help"
              ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
              : "text-[var(--ink-3)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
          )}
        >
          <HelpCircle className="h-3.5 w-3.5" />
          Help
        </a>
        <a
          href="#about"
          data-view="about"
          aria-current={activeView === "about" ? "page" : undefined}
          onClick={(e) => {
            e.preventDefault();
            navigate("#about");
          }}
          className={cn(
            "flex-1 inline-flex items-center justify-center gap-1.5 rounded-[var(--r-md)] px-2 py-1 text-[length:var(--fs-base)] font-medium no-underline",
            activeView === "about"
              ? "bg-[var(--shell-chrome-active)] text-[var(--accent-ink)]"
              : "text-[var(--ink-3)] hover:bg-[var(--shell-chrome-hover)] hover:text-[var(--ink-1)]",
          )}
        >
          <Info className="h-3.5 w-3.5" />
          About
        </a>
      </div>

      <div className="shrink-0 border-t border-[var(--line-default)] px-3 py-2.5 flex items-center gap-2">
        <button
          type="button"
          data-testid="account-button"
          onClick={() => navigate("#account")}
          aria-current={activeView === "account" ? "page" : undefined}
          className={cn(
            "flex-1 min-w-0 flex items-center gap-2 rounded-[var(--r-md)] px-1 py-0.5 text-left cursor-pointer",
            activeView === "account" ? "bg-[var(--shell-chrome-active)]" : "hover:bg-[var(--shell-chrome-hover)]",
          )}
          title={`${me.username} (${roleLabel})`}
        >
          <span className="h-7 w-7 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-ink)] inline-flex items-center justify-center text-xs font-bold shrink-0">
            {initial}
          </span>
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate text-xs font-semibold text-[var(--ink-1)]">{me.username}</span>
            <span className="block truncate text-xs text-[var(--ink-3)]">{roleLabel}</span>
          </span>
        </button>
      </div>
    </aside>
  );
}
