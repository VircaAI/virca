// SPDX-License-Identifier: AGPL-3.0-only

import { ApiError, appBasePath } from "../../src/api/client";

/**
 * The VPILOT console lives under VSERV at `<vserv>/pilot/` (first VPILOT) or `<vserv>/pilot/<n>/`.
 * `api` from the VSERV client resolves "/api/..." against the console's own folder, so it reaches
 * this VPILOT; these helpers reach VSERV itself (session, CSRF token, schedules, Ask links).
 */
export function vservRoot(): string {
  return appBasePath().replace(/pilot\/(\d+\/)?$/, "");
}

/** The VPILOT index in the address (`/pilot/2/` → 2), 0 for `/pilot/`. */
export function nodeIndex(): number {
  const m = appBasePath().match(/pilot\/(\d+)\/$/);
  return m ? Number(m[1]) : 0;
}

/** The console of VPILOT `index` (a full page load: each VPILOT has its own settings). */
export function nodeHref(index: number): string {
  return `${vservRoot()}pilot/${index === 0 ? "" : `${index}/`}`;
}

/** A VSERV Web UI address, e.g. vservHref("#asks/12"). */
export function vservHref(hash: string): string {
  return `${vservRoot()}${hash}`;
}

/** GET a VSERV JSON endpoint ("/api/me"). */
export async function vservGet<T>(path: string): Promise<T> {
  const res = await fetch(vservRoot() + path.replace(/^\/+/, ""), { credentials: "same-origin" });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // Not JSON: keep the status.
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}
