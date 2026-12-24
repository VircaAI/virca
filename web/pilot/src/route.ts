// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";

/** The console's hash route: `#settings`, `#traces`, `#traces/<run id>`, with `?key=value` filters. */
export interface PilotRoute {
  view: "settings" | "traces";
  id: string;
  query: URLSearchParams;
}

export function parsePilotHash(hash: string): PilotRoute {
  const raw = hash.replace(/^#\/?/, "");
  const [path, q = ""] = raw.split("?", 2);
  const [view, id = ""] = path.split("/").filter(Boolean);
  let decoded = id;
  try {
    decoded = decodeURIComponent(id);
  } catch {
    // Keep the raw segment.
  }
  return { view: view === "traces" ? "traces" : "settings", id: decoded, query: new URLSearchParams(q) };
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
