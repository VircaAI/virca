// SPDX-License-Identifier: AGPL-3.0-only

import contract from "./ui-contract.json";

export interface NavItemContract {
  view: string;
  label: string;
  permissions: string[];
  derivedFromSettings?: boolean;
  /** Items with the same group sit together under one collapsible entry of that name. */
  group?: string;
  /** A routable view that has no sidebar link (opened from another page). */
  hidden?: boolean;
  /** GETs the page makes on open, checked per permission by a server test. */
  reads?: string[];
}

export interface PillarContract {
  id: string;
  /** An empty label places primary links above the first section heading. */
  label: string;
  items: NavItemContract[];
}

export interface SettingsPageItemContract {
  key: string;
  label: string;
  permissions: string[];
  /** GET requests the page makes; each listed permission alone must be able to make them. */
  reads?: string[];
}

/** A Web UI link vserv sends in notifications, Slack cards, incident runs or invites (without `#`). */
export interface ServerDeepLinkContract {
  link: string;
  view: string;
}

export interface SettingsGroupContract {
  group: string;
  items: SettingsPageItemContract[];
}

export interface UiContract {
  version: number;
  requiredButtonLabels: { source: string; label: string }[];
  pillars: PillarContract[];
  utilityViews: string[];
  settingsPages: SettingsGroupContract[];
  routeAliases: Record<string, string>;
  serverDeepLinks: ServerDeepLinkContract[];
  permissions: string[];
}

export const UI_CONTRACT: UiContract = contract as UiContract;

export const BUTTON_LABELS = {
  APPROVE_AND_RUN: "Approve and run",
  APPROVE_STEP_PREFIX: "Approve step ",
  REJECT: "Reject",
  DEPLOY: "Deploy",
  DEPLOY_ALL: "Deploy all",
  MARK_FAMILIAR: "Mark familiar",
} as const;

export function hasAnyPermission(userPerms: readonly string[] | undefined, required: readonly string[]): boolean {
  if (required.length === 0) return true;
  if (!userPerms || userPerms.length === 0) return false;
  return required.some((p) => userPerms.includes(p));
}

export function getVisibleSettingsPages(userPerms: readonly string[] | undefined): SettingsGroupContract[] {
  return UI_CONTRACT.settingsPages
    .map((g) => ({
      group: g.group,
      items: g.items.filter((item) => hasAnyPermission(userPerms, item.permissions)),
    }))
    .filter((g) => g.items.length > 0);
}

export function canAccessSettings(userPerms: readonly string[] | undefined): boolean {
  return getVisibleSettingsPages(userPerms).length > 0;
}

export function getVisiblePillars(userPerms: readonly string[] | undefined): PillarContract[] {
  const settingsOk = canAccessSettings(userPerms);
  return UI_CONTRACT.pillars
    .map((pillar) => ({
      ...pillar,
      items: pillar.items.filter((item) =>
        item.derivedFromSettings ? settingsOk : hasAnyPermission(userPerms, item.permissions),
      ),
    }))
    .filter((pillar) => pillar.items.length > 0);
}
