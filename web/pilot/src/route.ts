// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";

export type PilotView = "health" | "settings" | "traces" | "usage" | "runs" | "history" | "audit" | "database" | "logs";

/** The console's hash route: `#settings`, `#traces`, `#traces/<run id>`, `#database/pilot/<table>`,
 * `#logs`, with `?key=value` filters. */
export interface PilotRoute {
  view: PilotView;
  /** The first segment after the view (a run id). */
  id: string;
  segments: string[];
  query: URLSearchParams;
  raw: string;
}

const VIEWS: PilotView[] = ["health", "settings", "traces", "usage", "runs", "history", "audit", "database", "logs"];

export function parsePilotHash(hash: string): PilotRoute {
  const raw = hash.replace(/^#\/?/, "");
  const [path, q = ""] = raw.split("?", 2);
  const [view = "", ...rest] = path.split("/").filter(Boolean);
  const segments = rest.map((s) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  });
  const v = VIEWS.includes(view as PilotView) ? (view as PilotView) : "health";
  return { view: v, id: segments[0] ?? "", segments, query: new URLSearchParams(q), raw };
}

export function usePilotRoute(): PilotRoute {
  const [hash, setHash] = useState(() => window.location.hash);
  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return parsePilotHash(hash);
}
