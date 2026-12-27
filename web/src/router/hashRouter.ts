// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { canAccessSettings, hasAnyPermission, UI_CONTRACT } from "../contracts";

export interface ParsedRoute {
  raw: string;
  view: string;
  segments: string[];
  originalView: string;
  originalSegments: string[];
}

export function parseHash(hash: string): ParsedRoute {
  // A "?query" tail (e.g. #audit?actor=kim) carries page state, not route segments.
  const cleaned = hash.replace(/^#\/?/, "").replace(/\?.*$/, "").trim();
  if (!cleaned) {
    return { raw: "overview", view: "overview", segments: [], originalView: "overview", originalSegments: [] };
  }
  const parts = cleaned
    .split("/")
    .filter(Boolean)
    .map((p) => {
      try {
        return decodeURIComponent(p);
      } catch {
        return p;
      }
    });
  const originalView = parts[0] || "overview";
  const originalSegments = parts.slice(1);

  if (originalView === "runs" && parts[1] && !["exec", "flow"].includes(parts[1])) {
    return { raw: cleaned, view: "runs", segments: ["exec", parts[1]], originalView, originalSegments };
  }

  // Old places of Approval lines (gone: role levels live on Roles and permissions) and of Approver
  // chain render their new page at once, until the redirect in useHashRoute fixes the address, so
  // no other guard sends them elsewhere first.
  if (originalView === "lines" || (originalView === "settings" && parts[1] === "lines")) {
    return { raw: cleaned, view: "roles", segments: [], originalView, originalSegments };
  }
  if (originalView === "approvals-setup") {
    const tab = new URLSearchParams(hash.split("?")[1] ?? "").get("tab");
    return { raw: cleaned, view: tab === "chain" ? "chain" : "roles", segments: [], originalView, originalSegments };
  }
  if (originalView === "settings" && parts[1] === "chain") {
    return { raw: cleaned, view: "chain", segments: [], originalView, originalSegments };
  }

  // Check 2-segment alias first (e.g. "settings/alert" -> "settings/event")
  if (parts.length >= 2) {
    const two = `${parts[0]}/${parts[1]}`;
    const mappedTwo = UI_CONTRACT.routeAliases[two];
    if (mappedTwo) {
      const mParts = mappedTwo.split("/");
      return {
        raw: cleaned,
        view: mParts[0],
        segments: [...mParts.slice(1), ...parts.slice(2)],
        originalView,
        originalSegments,
      };
    }
  }

  return {
    raw: cleaned,
    view: originalView,
    segments: originalSegments,
    originalView,
    originalSegments,
  };
}

export function isRouteAllowed(view: string, userPerms: readonly string[] | undefined): boolean {
  if (view === "decisions") {
    return isRouteAllowed("approvals", userPerms) || isRouteAllowed("requests", userPerms);
  }
  if (UI_CONTRACT.utilityViews.includes(view)) return true;
  for (const pillar of UI_CONTRACT.pillars) {
    for (const item of pillar.items) {
      if (item.view === view) {
        return item.derivedFromSettings ? canAccessSettings(userPerms) : hasAnyPermission(userPerms, item.permissions);
      }
    }
  }
  return false;
}

export function navigate(target: string, replace = false): void {
  const hash = target.startsWith("#") ? target : `#${target}`;
  if (window.location.hash === hash) return;
  if (replace) {
    window.history.replaceState(null, "", hash);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } else {
    window.location.hash = hash;
  }
}

export function inviteToken(hash: string): string | null {
  const match = /^#invite\/([^/?#]+)$/.exec(hash);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

export function useHashRoute(): ParsedRoute {
  const [route, setRoute] = useState<ParsedRoute>(() => parseHash(window.location.hash));

  useEffect(() => {
    const onHash = () => {
      // AuthGate handles public invitation links before protected route guards.
      if (!inviteToken(window.location.hash)) setRoute(parseHash(window.location.hash));
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    // The AI approver moved out of Settings, and its Decision history to its own log screen:
    // keep old links working, with their query.
    const old = route.originalView === "settings" && route.originalSegments[0] === "aiapprover";
    if (old || route.view === "ai-approver") {
      const hash = window.location.hash;
      const p = new URLSearchParams(hash.includes("?") ? hash.slice(hash.indexOf("?") + 1) : "");
      if (p.get("tab") === "history") {
        p.delete("tab");
        const qs = p.toString();
        navigate(`ai-approver-decisions${qs ? `?${qs}` : ""}`, true);
        return;
      }
      if (old) {
        const qs = p.toString();
        navigate(`ai-approver${qs ? `?${qs}` : ""}`, true);
        return;
      }
    }
    // Roles and permissions and Approver chain moved from Settings to the sidebar; Approval lines
    // are gone (role levels are on Roles and permissions).
    if (route.originalView !== route.view && ["lines", "approvals-setup"].includes(route.originalView)) {
      navigate(route.view, true);
      return;
    }
    const sub = route.originalView === "settings" ? route.originalSegments[0] : "";
    if (sub === "roles" || sub === "lines" || sub === "chain") {
      navigate(sub === "lines" ? "roles" : sub, true);
      return;
    }
    // The combined Decisions Inbox is now two screens: Approvals and Requests.
    if (route.originalView === "decisions") {
      const [k, id] = route.originalSegments;
      const to =
        (k === "deploy" || k === "function") && id ? `requests/${k}/${encodeURIComponent(id)}`
          : k === "requests" ? `requests${id ? `/${route.originalSegments.slice(1).map(encodeURIComponent).join("/")}` : ""}`
          : (k === "approval" || k === "approvals") && id ? `approvals/${encodeURIComponent(id)}`
          : k === "review" && id ? `approvals/review/${encodeURIComponent(id)}`
          : "approvals";
      navigate(to, true);
      return;
    }
    if (route.view === "runs" && route.segments[0] === "exec" && route.originalSegments[0] !== "exec") {
      navigate(`runs/exec/${encodeURIComponent(route.segments[1])}`, true);
    }
  }, [route]);

  return route;
}
