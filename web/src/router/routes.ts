// SPDX-License-Identifier: AGPL-3.0-only

import { lazy, type ComponentType } from "react";
import type { MeResponse } from "../api/types";
import type { ParsedRoute } from "./hashRouter";
import { OverviewPage } from "../features/overview/OverviewPage";

export interface RoutePageProps {
  me: MeResponse;
  route: ParsedRoute;
}

export type RouteComponent = ComponentType<RoutePageProps>;

const DecisionsInboxPage = lazy(() =>
  import("../features/decisions/DecisionsInboxPage").then((m) => ({ default: m.DecisionsInboxPage })),
);
const HostsPage = lazy(() =>
  import("../features/fleet/HostsPage").then((m) => ({ default: m.HostsPage })),
);
const ActionGroupsPage = lazy(() =>
  import("../features/fleet/ActionGroupsPage").then((m) => ({ default: m.ActionGroupsPage })),
);
const FunctionsPage = lazy(() =>
  import("../features/automation/FunctionsPage").then((m) => ({ default: m.FunctionsPage })),
);
const BooksPage = lazy(() =>
  import("../features/automation/ScriptsPage").then((m) => ({ default: m.BooksPage })),
);
const FlowsPage = lazy(() =>
  import("../features/automation/ScriptsPage").then((m) => ({ default: m.FlowsPage })),
);
const RunsPage = lazy(() =>
  import("../features/runs/RunsPage").then((m) => ({ default: m.RunsPage })),
);
const ActionLogsPage = lazy(() =>
  import("../features/action-logs/ActionLogsPage").then((m) => ({ default: m.ActionLogsPage })),
);
const SchedulesPage = lazy(() =>
  import("../features/schedules/SchedulesPage").then((m) => ({ default: m.SchedulesPage })),
);
const ReportsPage = lazy(() =>
  import("../features/reports/ReportsPage").then((m) => ({ default: m.ReportsPage })),
);
const DatabasePage = lazy(() =>
  import("../features/database/DatabasePage").then((m) => ({ default: m.DatabasePage })),
);
const AskPage = lazy(() =>
  import("../features/ask/AskPage").then((m) => ({ default: m.AskPage })),
);
const IncidentPipelinePage = lazy(() =>
  import("../features/incident-pipeline/IncidentPipelinePage").then((m) => ({ default: m.IncidentPipelinePage })),
);
const IncidentAgentPage = lazy(() =>
  import("../features/incident-agent/IncidentAgentPage").then((m) => ({ default: m.IncidentAgentPage })),
);
const IncidentGuidePage = lazy(() =>
  import("../features/incident-agent/IncidentGuidePage").then((m) => ({ default: m.IncidentGuidePage })),
);
const ExecutionRulesPage = lazy(() =>
  import("../features/incident-agent/ExecutionRulesPage").then((m) => ({ default: m.ExecutionRulesPage })),
);
const IncidentsPage = lazy(() =>
  import("../features/incidents/IncidentsPage").then((m) => ({ default: m.IncidentsPage })),
);
const UsersPage = lazy(() =>
  import("../features/users/UsersPage").then((m) => ({ default: m.UsersPage })),
);
const McpPage = lazy(() =>
  import("../features/mcp/McpPage").then((m) => ({ default: m.McpPage })),
);
const AuditPage = lazy(() =>
  import("../features/audit/AuditPage").then((m) => ({ default: m.AuditPage })),
);
const ServerLogPage = lazy(() =>
  import("../features/server-log/ServerLogPage").then((m) => ({ default: m.ServerLogPage })),
);
const VgentLogPage = lazy(() =>
  import("../features/vgent-log/VgentLogPage").then((m) => ({ default: m.VgentLogPage })),
);
const AiApproverDecisionsView = lazy(() =>
  import("../features/ai-approver-decisions/AiApproverDecisionsPage").then((m) => ({ default: m.AiApproverDecisionsView })),
);
const AccountPage = lazy(() =>
  import("../features/account/AccountPage").then((m) => ({ default: m.AccountPage })),
);
const HelpPage = lazy(() =>
  import("../features/help/HelpPage").then((m) => ({ default: m.HelpPage })),
);
const AboutPage = lazy(() =>
  import("../features/about/AboutPage").then((m) => ({ default: m.AboutPage })),
);
const AiApproverView = lazy(() =>
  import("../features/settings/core/AiApproverPage").then((m) => ({ default: m.AiApproverView })),
);
const RolesView = lazy(() => import("../features/settings/core/RolesPage").then((m) => ({ default: m.RolesView })));
const ChainView = lazy(() => import("../features/settings/core/ChainPage").then((m) => ({ default: m.ChainView })));
const SettingsLayout = lazy(() =>
  import("../features/settings/SettingsLayout").then((m) => ({ default: m.SettingsLayout })),
);

export const ROUTE_COMPONENTS = {
  overview: OverviewPage,
  approvals: DecisionsInboxPage,
  "ai-approver": AiApproverView,
  requests: DecisionsInboxPage,
  decisions: DecisionsInboxPage,
  hosts: HostsPage,
  groups: ActionGroupsPage,
  functions: FunctionsPage,
  books: BooksPage,
  flows: FlowsPage,
  runs: RunsPage,
  "action-logs": ActionLogsPage,
  schedules: SchedulesPage,
  pages: ReportsPage,
  database: DatabasePage,
  ask: AskPage,
  incidents: IncidentsPage,
  "incident-pipeline": IncidentPipelinePage,
  "incident-agent": IncidentAgentPage,
  "incident-guide": IncidentGuidePage,
  "incident-policy": ExecutionRulesPage,
  users: UsersPage,
  roles: RolesView,
  chain: ChainView,
  mcp: McpPage,
  audit: AuditPage,
  "server-log": ServerLogPage,
  "vgent-log": VgentLogPage,
  "ai-approver-decisions": AiApproverDecisionsView,
  account: AccountPage,
  help: HelpPage,
  about: AboutPage,
  settings: SettingsLayout,
} satisfies Record<string, RouteComponent>;

export type RouteView = keyof typeof ROUTE_COMPONENTS;
export type PageArchetype = "workspace" | "fluid" | "dashboard" | "docs" | "settings";

export function isRouteView(view: string): view is RouteView {
  return Object.hasOwn(ROUTE_COMPONENTS, view);
}

export const ROUTE_ARCHETYPES: Record<RouteView, PageArchetype> = {
  overview: "dashboard",
  approvals: "workspace",
  "ai-approver": "fluid",
  requests: "workspace",
  decisions: "workspace",
  hosts: "fluid",
  groups: "fluid",
  functions: "fluid",
  books: "fluid",
  flows: "fluid",
  runs: "fluid",
  "action-logs": "fluid",
  schedules: "fluid",
  pages: "fluid",
  ask: "fluid",
  incidents: "fluid",
  "incident-pipeline": "fluid",
  "incident-agent": "fluid",
  "incident-guide": "fluid",
  "incident-policy": "fluid",
  users: "fluid",
  roles: "fluid",
  chain: "fluid",
  mcp: "fluid",
  audit: "fluid",
  "server-log": "fluid",
  "vgent-log": "fluid",
  "ai-approver-decisions": "fluid",
  database: "fluid",
  account: "settings",
  help: "docs",
  about: "docs",
  settings: "settings",
};

export const VIEW_TITLES: Record<string, string> = {
  overview: "Overview",
  approvals: "Approvals",
  "ai-approver": "AI approver",
  requests: "Requests",
  decisions: "Decisions Inbox",
  incidents: "Incidents",
  "incident-pipeline": "Incident pipeline",
  "incident-agent": "Incident agent",
  "incident-guide": "Incident guide",
  "incident-policy": "Execution rules",
  ask: "Ask",
  runs: "Runs",
  "action-logs": "Action Logs",
  hosts: "Hosts",
  groups: "Action Groups",
  functions: "Host Functions",
  books: "Host Books",
  flows: "Workflows",
  schedules: "Schedules",
  pages: "Reports",
  mcp: "MCP Tokens",
  users: "Users",
  roles: "Roles and permissions",
  chain: "Approver chain",
  audit: "Audit Log",
  "server-log": "Server Log",
  "vgent-log": "VGENT Log",
  "ai-approver-decisions": "AI Approver Decisions",
  database: "DB Explorer",
  settings: "Settings",
  account: "Account",
  help: "Help",
  about: "About",
};
