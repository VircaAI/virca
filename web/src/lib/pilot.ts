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

/**
 * The one browser tab every console link opens in: a second click brings back the same tab instead
 * of piling up new ones. Same origin and opened by VIRCA, so the console's Close can `window.close()`.
 */
export const PILOT_WINDOW = "vpilot";

/** People who may open the console (the link is hidden from everyone else). */
export function canOpenPilot(permissions: readonly string[]): boolean {
  return permissions.includes("pilot.view");
}
