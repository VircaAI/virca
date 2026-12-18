// SPDX-License-Identifier: AGPL-3.0-only

import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, appBasePath, appOriginPath, appPath, appUrl } from "./client";
import { buildGettingStartedCommand } from "../features/help/HelpPage";
import { pagesApi } from "../features/reports/api";
import { buildAskCurlExample } from "../features/settings/integrations/AskSourcesPage";
import { buildEventCurlExample } from "../features/settings/integrations/EventSourcesPage";
import { InviteBanner } from "../features/users/InviteBanner";

/** Pretends the page was loaded from `href`, the way a reverse proxy mount looks to the browser. */
function mountAt(href: string) {
  document.head.querySelectorAll("base").forEach((b) => b.remove());
  const base = document.createElement("base");
  base.href = href;
  document.head.appendChild(base);
}

afterEach(() => {
  document.head.querySelectorAll("base").forEach((b) => b.remove());
  vi.restoreAllMocks();
});

const MOUNTS = [
  { href: "http://localhost:7800/", origin: "http://localhost:7800", base: "/" },
  { href: "https://ops.example.com/virca/", origin: "https://ops.example.com/virca", base: "/virca/" },
  // The hash route and query string never change the mount point.
  { href: "https://ops.example.com/virca/?x=1#runs/exec/42", origin: "https://ops.example.com/virca", base: "/virca/" },
];

describe.each(MOUNTS)("served at $href", ({ href, origin, base }) => {
  it("resolves server root paths under the mount point", () => {
    mountAt(href);
    expect(appBasePath()).toBe(base);
    expect(appOriginPath()).toBe(origin);
    expect(appPath("/api/hosts")).toBe(`${base}api/hosts`);
    expect(appPath("/legal/LICENSE")).toBe(`${base}legal/LICENSE`);
    expect(pagesApi.docUrl("pg 1")).toBe(`${base}api/page-runs/pg%201/doc`);
    expect(appUrl("/mcp")).toBe(`${origin}/mcp`);
    expect(appUrl("/#invite/abc")).toBe(`${origin}/#invite/abc`);
  });

  it("sends API and legal requests under the mount point", async () => {
    mountAt(href);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).includes("/legal/")
        ? new Response("license", { headers: { "content-type": "text/plain" } })
        : new Response("{}", { headers: { "content-type": "application/json" } }),
    );
    await api.get("/api/me");
    await api.post("/api/logout");
    await api.getText("/legal/LICENSE");
    expect(fetchMock.mock.calls.map(([u]) => String(u))).toEqual([
      `${base}api/me`,
      `${base}api/logout`,
      `${base}legal/LICENSE`,
    ]);
  });

  it("builds copyable MCP, webhook and invite URLs with the mount point", () => {
    mountAt(href);
    expect(buildGettingStartedCommand("T")).toContain(` ${origin}/mcp `);
    expect(buildAskCurlExample("ops", "T", "")).toContain(`URL='${origin}/api/hook/ask/ops'`);
    expect(buildAskCurlExample("ops", "T", "")).toContain(`curl -s "${origin}$(`);
    expect(buildEventCurlExample("wt", "T", "", "generic")).toContain(`URL='${origin}/api/hook/event/wt'`);
    render(
      <InviteBanner
        result={{ username: "kim", dm_sent: false, invite_url: null, invite_path: "/#invite/tok" }}
        dismiss={() => {}}
      />,
    );
    expect(screen.getByText(`${origin}/#invite/tok`)).toBeInTheDocument();
  });
});
