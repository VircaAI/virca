// SPDX-License-Identifier: AGPL-3.0-only

import { appPath } from "../api/client";

/**
 * The VPILOT console (served by VPILOT, forwarded by VSERV at `<vserv>/pilot/`): AI settings, LLM
 * keys, profiles, routes, budgets and run traces. `hash` picks the screen: "#settings",
 * "#traces?ref=ask:12".
 */
export function pilotHref(hash = ""): string {
  return appPath("pilot/") + hash;
}

/** People who may open the console (the link is hidden from everyone else). */
export function canOpenPilot(permissions: readonly string[]): boolean {
  return permissions.includes("pilot.view");
}
