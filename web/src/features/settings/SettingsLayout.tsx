// SPDX-License-Identifier: AGPL-3.0-only

import { ErrorBoundary } from "../../components/ui/ErrorBoundary";
import { skipToken, useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useEffect, useMemo, type ComponentType } from "react";
import type { MeResponse } from "../../api/types";
import { PageLayout } from "../../components/layout/PageLayout";
import { Card, EmptyState, Skeleton } from "../../components/ui/Card";
import { getVisibleSettingsPages } from "../../contracts";
import { SubNav } from "../../components/layout/SubNav";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
export interface SettingsSubPageProps {
  me: MeResponse;
}

/** Each settings page loads as its own chunk the first time someone opens it. */
function page<M>(load: () => Promise<M>, pick: (m: M) => ComponentType<SettingsSubPageProps>) {
  return lazy(async () => ({ default: pick(await load()) }));
}

const CORE_PAGES: Record<string, ComponentType<SettingsSubPageProps>> = {
  roles: page(() => import("./core/RolesPage"), (m) => m.RolesPage),
  chain: page(() => import("./core/ChainPage"), (m) => m.ChainPage),
  lines: page(() => import("./core/LinesPage"), (m) => m.LinesPage),
  proposals: page(() => import("./core/ProposalsPage"), (m) => m.ProposalsPage),
  history: page(() => import("./core/SettingsHistoryPage"), (m) => m.SettingsHistoryPage),
  general: page(() => import("./core/GeneralPage"), (m) => m.GeneralPage),
  limits: page(() => import("./core/LimitsPage"), (m) => m.LimitsPage),
  aiharness: page(() => import("../ai-harness/AiHarnessPage"), (m) => m.AiHarnessPage),
  vpilots: page(() => import("./core/VpilotsPage"), (m) => m.VpilotsPage),
  aiapprover: page(() => import("./core/AiApproverPage"), (m) => m.AiApproverPage),
};

export const INTEGRATION_PAGES: Record<string, ComponentType<SettingsSubPageProps>> = {
  notifications: page(() => import("./integrations/NotificationsSettingsPage"), (m) => m.NotificationsSettingsPage),
  chat: page(() => import("./integrations/ChatSettingsPage"), (m) => m.ChatSettingsPage),
  ask: page(() => import("./integrations/AskSourcesPage"), (m) => m.AskSourcesPage),
  event: page(() => import("./integrations/EventSourcesPage"), (m) => m.EventSourcesPage),
  incidentrules: page(() => import("./integrations/IncidentRulesPage"), (m) => m.IncidentRulesPage),
};

export const ALL_SETTINGS_PAGES: Record<string, ComponentType<SettingsSubPageProps>> = {
  ...CORE_PAGES,
  ...INTEGRATION_PAGES,
};

const SETTINGS_KEY_ALIASES: Record<string, string> = {
  alert: "event",
};

const SETTINGS_DENSITY: Record<string, "form" | "table"> = {
  general: "form", limits: "form", aiharness: "table", vpilots: "table", aiapprover: "table",
  roles: "table", chain: "table", lines: "table", proposals: "table", history: "table",
  notifications: "table", chat: "table", ask: "table", event: "table", incidentrules: "table",
};

export function SettingsLayout({ me, route }: RoutePageProps) {
  const visibleGroups = useMemo(() => getVisibleSettingsPages(me.permissions), [me.permissions]);
  const allVisibleItems = useMemo(() => visibleGroups.flatMap((g) => g.items), [visibleGroups]);

  const rawRequestedKey = route.segments[0];
  const requestedKey = rawRequestedKey ? (SETTINGS_KEY_ALIASES[rawRequestedKey] ?? rawRequestedKey) : undefined;
  const client = useQueryClient();
  const { data: last } = useQuery<string>({
    queryKey: ["last-settings", me.username],
    queryFn: skipToken,
    gcTime: Infinity,
  });
  const activeItem =
    allVisibleItems.find((item) => item.key === requestedKey) ??
    allVisibleItems.find((item) => item.key === last) ??
    allVisibleItems[0];

  useEffect(() => {
    if (!activeItem) return;
    client.setQueryData(["last-settings", me.username], activeItem.key);
    if (route.originalSegments[0] !== activeItem.key) {
      navigate(`settings/${activeItem.key}`, true);
    }
  }, [activeItem, client, me.username, route]);

  if (!activeItem) {
    return (
      <EmptyState
        title="No settings you can change."
        description="Your current roles do not include any settings management permissions."
      />
    );
  }

  const ActiveComponent = CORE_PAGES[activeItem.key] ?? INTEGRATION_PAGES[activeItem.key];

  return (
    <PageLayout
      archetype="settings" density={SETTINGS_DENSITY[activeItem.key]}
      subNav={
        <Card className="p-2.5">
          <SubNav
            label="Settings navigation"
            base="settings"
            current={activeItem.key}
            groups={visibleGroups}
            groupAttr="data-settings-group"
          />
        </Card>
      }
    >
      {ActiveComponent ? (
        <ErrorBoundary resetKey={activeItem.key}>
          <Suspense fallback={<Skeleton className="h-64 w-full" />}>
            <ActiveComponent me={me} />
          </Suspense>
        </ErrorBoundary>
      ) : (
        <EmptyState title="Settings page unavailable" description="This settings view is not registered." />
      )}
    </PageLayout>
  );
}
