// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { parseHash } from "../../router/hashRouter";
import { actionOptions, AuditPage, auditStateToHash, buildAuditParams, parseAuditState } from "./AuditPage";

const me: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: ["audit.read"],
  decide_max: "critical",
  csrf: "t",
  welcome_seen: true,
  vgent_port: 7800,
};

const json = (data: unknown) => new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } });

const entry = (id: number) => ({ id, at_ms: 1_700_000_000_000, actor: "kim", action: "ai.call", target: "h1", detail: `long detail ${id} `.repeat(30) });

function setup(hash: string, total = 120) {
  window.location.hash = hash;
  const calls = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url === "/api/audit/actions") return json({ actions: [{ action: "ai.call", count: 3 }, { action: "ai.enabled", count: 1 }, { action: "logout", count: 2 }] });
    const p = new URLSearchParams(url.split("?")[1]);
    return json({ items: [entry(1), entry(2)], total, offset: Number(p.get("offset")), limit: Number(p.get("limit")) });
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <AuditPage me={me} route={parseHash(hash)} />
    </QueryClientProvider>,
  );
  const auditUrls = () => calls.mock.calls.map(([u]) => String(u)).filter((u) => u.startsWith("/api/audit?"));
  return { auditUrls };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.location.hash = "";
  localStorage.clear();
});

describe("audit query state", () => {
  it("round-trips through the hash and keeps the plain route", () => {
    const s = parseAuditState("#audit?range=custom&from=2026-01-01T00:00:00&actor=kim&action=ai.*&q=x%20y&page=3");
    expect(s).toMatchObject({ range: "custom", from: "2026-01-01T00:00:00", actor: "kim", action: "ai.*", q: "x y", page: 2 });
    expect(parseAuditState(`#${auditStateToHash(s)}`)).toEqual(s);
    expect(auditStateToHash(parseAuditState("#audit"))).toBe("audit");
    expect(parseHash("#audit?actor=kim").view).toBe("audit");
  });

  it("builds the API query from filters", () => {
    const s = { ...parseAuditState("#audit?range=24h&actor=kim&action=ai.*&target=h1&q=boom&page=2"), from: "" };
    const p = new URLSearchParams(buildAuditParams(s, 20, 100_000_000));
    expect(Object.fromEntries(p)).toEqual({
      offset: "20", limit: "20", from_ms: String(100_000_000 - 86_400_000), actor: "kim", action: "ai.*", target: "h1", q: "boom",
    });
    const all = new URLSearchParams(buildAuditParams(parseAuditState("#audit"), 50, 1));
    expect(all.has("from_ms")).toBe(false);
  });

  it("opens one entry by id and shows a configuration change old to new", async () => {
    window.location.hash = "#audit?id=7";
    const calls = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/audit/actions") return json({ actions: [] });
      return json({
        items: [
          { id: 7, at_ms: 1, actor: "boss", action: "user.changed", target: "kim", detail: "roles", old_value: "roles=operator", new_value: "roles=supervisor" },
          { id: 6, at_ms: 1, actor: "boss", action: "user.password_changed", target: "kim", detail: "self", old_value: "", new_value: "", secret: true },
          { id: 5, at_ms: 1, actor: "boss", action: "pilot.setting", target: "ask_wait_timeout_hours", detail: "127.0.0.1:7803 · pilot/1/#audit" },
        ],
        total: 2, offset: 0, limit: 50,
      });
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(<QueryClientProvider client={client}><AuditPage me={me} route={parseHash("#audit?id=7")} /></QueryClientProvider>);
    expect(await screen.findByTestId("change-7")).toHaveTextContent("roles=operator → roles=supervisor");
    expect(screen.getByText(/changed \(secret/)).toBeInTheDocument();
    expect(screen.getByTestId("audit-one-entry")).toHaveTextContent("Entry #7 only");
    expect(screen.getByRole("link", { name: "VPILOT console Audit Log" })).toHaveAttribute("href", "pilot/1/#audit");
    expect(calls.mock.calls.some(([u]) => String(u).includes("id=7"))).toBe(true);
  });

  it("groups actions by prefix", () => {
    const o = actionOptions([{ action: "ai.call", count: 3 }, { action: "ai.enabled", count: 1 }, { action: "logout", count: 2 }]);
    expect(o[0]).toEqual({ value: "ai.*", label: "ai.* (4)" });
    expect(o.map((x) => x.value)).toEqual(["ai.*", "ai.call", "ai.enabled", "logout"]);
  });
});

describe("AuditPage", () => {
  it("pages, filters, and mirrors state in the URL", async () => {
    const { auditUrls } = setup("#audit?actor=kim");
    await screen.findByText("Page 1 of 3 · 120 entries");
    expect(auditUrls()[0]).toContain("actor=kim");

    fireEvent.click(screen.getByLabelText("Next page"));
    await screen.findByText("Page 2 of 3 · 120 entries");
    expect(window.location.hash).toBe("#audit?actor=kim&page=2");
    await waitFor(() => expect(auditUrls().at(-1)).toContain("offset=50"));

    fireEvent.click(screen.getByLabelText("Last page"));
    await screen.findByText("Page 3 of 3 · 120 entries");
    expect(screen.getByLabelText("Next page")).toBeDisabled();

    await screen.findByRole("option", { name: "ai.* (4)" });
    fireEvent.change(screen.getByLabelText("Filter by action"), { target: { value: "ai.*" } });
    await waitFor(() => expect(auditUrls().at(-1)).toContain("action=ai.*"));
    expect(window.location.hash).toBe("#audit?actor=kim&action=ai.*");
    expect(screen.getByTestId("page-info")).toHaveTextContent("Page 1 of 3");

    fireEvent.change(screen.getByLabelText("Rows per page"), { target: { value: "20" } });
    await waitFor(() => expect(auditUrls().at(-1)).toContain("limit=20"));
    expect(localStorage.getItem("virca.audit.pageSize")).toBe("20");
    await screen.findByText("Page 1 of 6 · 120 entries");
  });

  it("keeps all filters in one wrapping row", async () => {
    setup("#audit?range=custom");
    const row = await screen.findByTestId("audit-filters");
    expect(row.className).toMatch(/\bflex-row\b/);
    expect(row.className).toMatch(/\bflex-wrap\b/);
    expect(row.className).not.toMatch(/flex-col|grid/);
    for (const label of ["Time range", "From", "To", "Filter by actor", "Filter by action", "Filter by target", "Search audit log"]) {
      expect(row.contains(screen.getByLabelText(label))).toBe(true);
    }
    expect(row.contains(screen.getByRole("button", { name: /Refresh/ }))).toBe(true);
    expect(screen.getByLabelText("Filter by action").parentElement?.className).toContain("w-48");
    // Footer: page size and pager share one row.
    const size = screen.getByLabelText("Rows per page");
    expect(size.className).toContain("w-20");
    expect(size.closest("label")?.className).toContain("whitespace-nowrap");
    const footer = size.closest("label")?.parentElement;
    expect(footer?.className).toContain("justify-between");
    expect(footer?.contains(screen.getByTestId("page-info"))).toBe(true);
  });

  it("opens the full entry in a dialog", async () => {
    setup("#audit");
    const cells = await screen.findAllByText("ai.call");
    fireEvent.click(cells[0]);
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent(entry(1).detail.trim());
  });
});
